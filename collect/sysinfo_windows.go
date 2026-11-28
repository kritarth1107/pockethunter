//go:build windows

package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"
)

// One read-only PowerShell/WMI query (built into Windows, nothing installed).
const wmiScript = `$ErrorActionPreference='SilentlyContinue';$o=[ordered]@{};
$o.bios=Get-CimInstance Win32_BIOS|Select-Object SerialNumber,Manufacturer,SMBIOSBIOSVersion;
$o.cs=Get-CimInstance Win32_ComputerSystem|Select-Object Manufacturer,Model,Domain,PartOfDomain,TotalPhysicalMemory,UserName,SystemType;
$o.enclosure=Get-CimInstance Win32_SystemEnclosure|Select-Object SerialNumber,SMBIOSAssetTag;
$o.board=Get-CimInstance Win32_BaseBoard|Select-Object Manufacturer,Product,SerialNumber;
$o.os=Get-CimInstance Win32_OperatingSystem|Select-Object Caption,Version,BuildNumber,OSArchitecture,RegisteredUser,@{n='InstallDate';e={$_.InstallDate.ToString('yyyy-MM-dd HH:mm:ss')}},@{n='LastBootUpTime';e={$_.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss')}};
$o.cpu=@(Get-CimInstance Win32_Processor|Select-Object Name,NumberOfCores);
$o.disks=@(Get-CimInstance Win32_DiskDrive|Select-Object Model,SerialNumber,Size,InterfaceType,MediaType);
$o.volumes=@(Get-CimInstance Win32_LogicalDisk|Select-Object DeviceID,VolumeName,FileSystem,Size,FreeSpace,VolumeSerialNumber,DriveType);
$o.net=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true'|Select-Object Description,MACAddress,IPAddress,DefaultIPGateway,DNSServerSearchOrder,DHCPServer);
$o.gpu=@(Get-CimInstance Win32_VideoController|Select-Object Name,AdapterRAM,DriverVersion);
$o.av=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct|Select-Object displayName,productState);
$o.bitlocker=@(Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume|Select-Object DriveLetter,ProtectionStatus,ConversionStatus);
$o.tpm=Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm|Select-Object IsEnabled_InitialValue,IsActivated_InitialValue,SpecVersion;
$o.secureboot=try{[string](Confirm-SecureBootUEFI)}catch{'not supported or unknown'};
$o.accounts=@(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True'|Select-Object Name,FullName,Disabled,SID);
$o|ConvertTo-Json -Depth 4 -Compress`

func identifyPlatform(s *SystemInfo) {
	s.LoggedOnUser = os.Getenv("USERDOMAIN") + `\` + os.Getenv("USERNAME")
	s.Domain = os.Getenv("USERDOMAIN")

	// Registry first: always available, no PowerShell needed.
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.READ|registry.WOW64_64KEY); err == nil {
		str := func(n string) string { v, _, _ := k.GetStringValue(n); return v }
		s.OSName = str("ProductName")
		if dv := str("DisplayVersion"); dv != "" {
			s.OSVersion = dv
		} else {
			s.OSVersion = str("ReleaseId")
		}
		s.OSBuild = str("CurrentBuild")
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
			s.OSBuild += fmt.Sprintf(".%d", ubr)
		}
		if strings.HasPrefix(s.OSName, "Windows 10") && atoiSafe(s.OSBuild) >= 22000 {
			s.OSName = strings.Replace(s.OSName, "Windows 10", "Windows 11", 1) // registry still says 10 on 11
		}
		if t, _, err := k.GetIntegerValue("InstallDate"); err == nil && t > 0 {
			s.OSInstallDate = time.Unix(int64(t), 0).Format("2006-01-02 15:04:05")
		}
		s.RegisteredUser = str("RegisteredOwner")
		k.Close()
	} else {
		s.Errors = append(s.Errors, "registry CurrentVersion: "+err.Error())
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.READ|registry.WOW64_64KEY); err == nil {
		s.MachineGUID, _, _ = k.GetStringValue("MachineGuid")
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.READ); err == nil {
		s.Manufacturer, _, _ = k.GetStringValue("SystemManufacturer")
		s.Model, _, _ = k.GetStringValue("SystemProductName")
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.READ); err == nil {
		s.CPU, _, _ = k.GetStringValue("ProcessorNameString")
		s.CPU = strings.TrimSpace(s.CPU)
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`, registry.READ); err == nil {
		if n, _, err := k.GetStringValue("TimeZoneKeyName"); err == nil && n != "" {
			s.TimeZone = n + " — " + s.TimeZone
		}
		k.Close()
	}

	// WMI for serial numbers, disks and network details.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", wmiScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		s.Errors = append(s.Errors, "WMI query: "+err.Error())
		return
	}
	var w map[string]any
	if err := json.Unmarshal(out, &w); err != nil {
		s.Errors = append(s.Errors, "WMI output: "+err.Error())
		return
	}
	s.Raw = w
	get := func(obj, field string) string {
		for _, m := range list(w[obj]) {
			if v := strings.TrimSpace(fmt.Sprint(m[field])); v != "" && v != "<nil>" {
				return v
			}
		}
		return ""
	}
	if v := get("bios", "SerialNumber"); v != "" {
		s.SerialNumber = v
	}
	if junkSerial.MatchString(s.SerialNumber) || s.SerialNumber == "" {
		if v := get("enclosure", "SerialNumber"); v != "" && !junkSerial.MatchString(v) {
			s.SerialNumber = v
		} else if v := get("board", "SerialNumber"); v != "" && !junkSerial.MatchString(v) {
			s.SerialNumber = v
		}
	}
	if v := get("cs", "Manufacturer"); v != "" {
		s.Manufacturer = v
	}
	if v := get("cs", "Model"); v != "" {
		s.Model = v
	}
	if v := get("cs", "Domain"); v != "" {
		s.Domain = v
	}
	if v := get("cs", "UserName"); v != "" {
		s.LoggedOnUser = v
	}
	if v := get("cs", "TotalPhysicalMemory"); v != "" {
		var b float64
		fmt.Sscan(v, &b)
		s.RAM = fmt.Sprintf("%.1f GB", b/(1<<30))
	}
	if v := get("os", "Caption"); v != "" {
		s.OSName = v
	}
	if v := get("os", "InstallDate"); v != "" {
		s.OSInstallDate = v
	}
	s.LastBoot = get("os", "LastBootUpTime")
	for _, d := range list(w["disks"]) {
		var size float64
		fmt.Sscan(fmt.Sprint(d["Size"]), &size)
		s.Disks = append(s.Disks, fmt.Sprintf("%v (%s, %.0f GB) serial %v", d["Model"], d["InterfaceType"], size/1e9, strings.TrimSpace(fmt.Sprint(d["SerialNumber"]))))
	}
	for _, v := range list(w["volumes"]) {
		var size float64
		fmt.Sscan(fmt.Sprint(v["Size"]), &size)
		s.Volumes = append(s.Volumes, fmt.Sprintf("%v %v (%v, %.0f GB) volume serial %v", v["DeviceID"], v["VolumeName"], v["FileSystem"], size/1e9, v["VolumeSerialNumber"]))
	}
	for _, g := range list(w["gpu"]) {
		var ram float64
		fmt.Sscan(fmt.Sprint(g["AdapterRAM"]), &ram)
		s.GPUs = append(s.GPUs, fmt.Sprintf("%v (%.1f GB, driver %v)", g["Name"], ram/(1<<30), g["DriverVersion"]))
	}
	for _, a := range list(w["av"]) {
		s.Antivirus = append(s.Antivirus, fmt.Sprint(a["displayName"]))
	}
	for _, b := range list(w["bitlocker"]) {
		st := map[string]string{"0": "not protected", "1": "BitLocker ON", "2": "unknown"}[fmt.Sprint(b["ProtectionStatus"])]
		s.Encryption = append(s.Encryption, fmt.Sprintf("%v %s", b["DriveLetter"], st))
	}
	if t := list(w["tpm"]); len(t) > 0 {
		s.TPM = fmt.Sprintf("present, enabled=%v, version %v", t[0]["IsEnabled_InitialValue"], t[0]["SpecVersion"])
	}
	if v, ok := w["secureboot"]; ok {
		s.SecureBoot = fmt.Sprint(v)
	}
	for _, a := range list(w["accounts"]) {
		s.LocalAccounts = append(s.LocalAccounts, fmt.Sprintf("%v (%v) disabled=%v %v", a["Name"], a["FullName"], a["Disabled"], a["SID"]))
	}
	if nets := list(w["net"]); len(nets) > 0 {
		s.Network = nil
		for _, n := range nets {
			a := NetAdapter{Name: fmt.Sprint(n["Description"]), MAC: fmt.Sprint(n["MACAddress"])}
			for _, ip := range anyList(n["IPAddress"]) {
				a.IPs = append(a.IPs, fmt.Sprint(ip))
			}
			s.Network = append(s.Network, a)
		}
	}
}

// list normalises ConvertTo-Json output (object or array) to a slice.
func list(v any) []map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return []map[string]any{x}
	case []any:
		var out []map[string]any
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func anyList(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case nil:
		return nil
	}
	return []any{v}
}

func atoiSafe(s string) int {
	n := 0
	fmt.Sscan(s, &n)
	return n
}
