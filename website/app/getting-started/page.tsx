import { CopyBlock } from "@/components/CopyBlock";
import { Breadcrumbs, PageHero, Sources } from "@/components/PageHero";
import { pageMeta } from "@/lib/site";

export const metadata = pageMeta({
  title: "Getting started",
  description:
    "Download PocketHunter, collect in boot mode or live mode, use a pen drive or boot stick, analyse a case, and build the Go tools from source.",
  path: "/getting-started/",
});

export default function StartPage() {
  return (
    <div className="wrap prose">
      <Breadcrumbs items={[{ href: "/", label: "Home" }, { label: "Getting started" }]} />
      <PageHero
        kicker="PH-DOC / 06"
        title="From a release file to a report."
        lede="Downloads come from the GitHub releases of kritarth1107/pockethunter. Release builds check a signed pockethunter.lic that is valid for 36 months. The officer sheets in packaging/ are the field procedure; this page collects the commands those docs give."
      />

      <h2>Release files</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">File</th>
              <th scope="col">Use</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>PocketHunter-Device-System-&lt;version&gt;.img.gz</td>
              <td>System partition for the collector device: boot system and START-HERE.</td>
            </tr>
            <tr>
              <td>PocketHunter-BootStick-&lt;version&gt;.img.gz</td>
              <td>Boot system for an ordinary USB stick of 2 GB or more. Collections are not device-signed.</td>
            </tr>
            <tr>
              <td>PocketHunter-Firmware-ESP32P4-&lt;version&gt;.zip</td>
              <td>Device firmware.</td>
            </tr>
            <tr>
              <td>PocketHunter-PenDrive-&lt;version&gt;.zip</td>
              <td>Windows 64/32-bit and Linux x86-64/ARM64 collectors, plus the launcher.</td>
            </tr>
            <tr>
              <td>PocketHunter-Analyzer-Windows-&lt;version&gt;.zip</td>
              <td>Analyzer for a Windows investigator PC. No installer.</td>
            </tr>
            <tr>
              <td>PocketHunter-Analyzer-Linux-&lt;version&gt;.tar.gz</td>
              <td>Analyzer for a Linux investigator PC.</td>
            </tr>
            <tr>
              <td>PocketHunter-Boot-Components-&lt;version&gt;.txt</td>
              <td>Exact Ubuntu package versions in that boot system.</td>
            </tr>
            <tr>
              <td>SHA256SUMS.txt</td>
              <td>Checksums for the release.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <CopyBlock code="sha256sum -c SHA256SUMS.txt --ignore-missing" label="Check a download" />

      <h2>Boot mode, with the device</h2>
      <ol>
        <li>Plug the device straight into a USB port of the PC, not a hub.</li>
        <li>
          Switch the PC on and open its boot menu, then choose the PocketHunter / USB entry. The device sheet
          lists Dell F12, HP F9 (or Esc, then F9), Lenovo F12 or the Novo button, Acer F12, Asus F8 or Esc, MSI
          F11, Samsung F2 or Esc, Toshiba F12.
        </li>
        <li>Watch the device screen. When it shows DONE, remove the device. The PC switches itself off.</li>
      </ol>
      <p>
        Secure Boot stays on. Some Secured-core PCs need “Allow Microsoft 3rd-party UEFI CA” in the BIOS. Macs
        and a password-locked boot menu cannot take this path. BitLocker disks that are locked need live mode
        instead, while the PC is still unlocked.
      </p>

      <h2>Live mode, with the device</h2>
      <p>On Windows, open the PH-SYSTEM drive and double-click START-HERE.exe. On Linux:</p>
      <CopyBlock code="sudo sh /media/<user>/PH-SYSTEM/collect-linux.sh" label="Linux live collection" />

      <h2>Boot stick, no device</h2>
      <p>
        Write <code>PocketHunter-BootStick-&lt;version&gt;.img.gz</code> to a USB stick of 2 GB or more. Copy{" "}
        <code>pockethunter.lic</code> to its PH-SYSTEM partition. Collections land in <code>Cases/</code> on
        PH-EVIDENCE. Grow that partition to fill the stick with any partition tool. They are not device-signed.
      </p>
      <CopyBlock
        code={`# example tools named in the README: balenaEtcher, or
gunzip -c PocketHunter-BootStick-<version>.img.gz | sudo dd of=/dev/sdX bs=4M conv=fsync`}
        label="Write a boot stick"
      />

      <h2>Pen drive, live mode only</h2>
      <p>Format exFAT, then unzip the pen-drive package to the root so these names sit there:</p>
      <CopyBlock
        code={`Collect.exe
Collect-32bit.exe
collect-linux.sh
collect-linux
collect-linux-arm64
Cases/`}
      />
      <p>Windows: double-click Collect.exe and accept the administrator prompt. Linux:</p>
      <CopyBlock code="sh /media/<user>/<DRIVE>/collect-linux.sh" />
      <p>
        Remove the drive only when the green COLLECTION COMPLETE line appears. On Ubuntu, eject it as well.
        The four on-screen steps are: saving system details and live data, finding crypto evidence, copying,
        sealing.
      </p>
      <p>A disk that was removed from a PC that cannot be unlocked:</p>
      <CopyBlock
        code={`Collect.exe -root E:\\
sh collect-linux.sh -root /media/user/DISK`}
        label="Collect a removed disk"
      />

      <h2>Android</h2>
      <p>
        Unzip Google&apos;s SDK Platform-Tools onto the drive so <code>platform-tools</code> sits next to
        Collect.exe. On the phone, enable developer options and USB debugging, connect it, and run:
      </p>
      <CopyBlock
        code={`Collect-Android.cmd
sh collect-android.sh`}
        label="Windows, then Linux"
      />
      <p>Tap Allow on the phone. App-private data is not collected. The collector is tested against a simulated phone.</p>

      <h2>Analyze</h2>
      <p>
        Keep the analyzer on the investigator&apos;s PC. Put <code>pockethunter.lic</code> next to it, or in{" "}
        <code>Documents/PocketHunter</code>. Plug in the drive and start{" "}
        <code>PocketHunter-Analyzer.exe</code> or <code>./pockethunter-analyzer</code>. For photos:
      </p>
      <CopyBlock code="sudo apt install tesseract-ocr" label="Tesseract on Ubuntu" />
      <p>
        On Windows the analyzer looks for the UB Mannheim build in <code>C:\Program Files\Tesseract-OCR</code>.
        You can also pass <code>-tesseract PATH</code> or place it in an <code>ocr</code> folder beside the
        program. <code>-noocr</code> turns it off.
      </p>
      <CopyBlock
        code={`pockethunter-analyzer -address TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE
pockethunter-analyzer -chat`}
        label="Address assistant"
      />
      <p>
        Other flags named in the analyzer sheet: <code>-edit</code>, <code>-from</code>, <code>-store</code>,{" "}
        <code>-redo</code>, <code>-license</code>, <code>-ai MODEL</code>, <code>-noai</code>. Reports for one
        address land in <code>Documents/PocketHunter/Cases/address-reports</code>.
      </p>

      <h2>Build the Go tools</h2>
      <CopyBlock
        code={`git clone https://github.com/kritarth1107/pockethunter
cd pockethunter
VERSION=dev ./scripts/build.sh
go test ./...
scripts/e2e.sh /tmp/ph-e2e`}
        label="Host build and tests"
      />
      <CopyBlock
        code={`boot/fetch-ubuntu.sh /tmp/ph-fetch
BOOT_FETCH=/tmp/ph-fetch VERSION=dev ./scripts/build.sh
boot/test-qemu.sh /tmp/ph-fetch /tmp/ph-qemu
MODE=stick boot/test-qemu.sh /tmp/ph-fetch /tmp/ph-qemu2`}
        label="Boot system, needs qemu-system-x86, ovmf, ntfs-3g, gpgv, ubuntu-keyring"
      />
      <p>
        Firmware is a separate Docker build. The commands, and the warning about eFuses, are on the{" "}
        <a href="/build/">build page</a>.
      </p>
      <p>
        Refresh the bundled OFAC list with <code>scripts/update-ofac.sh</code>. Regenerate wallet ID tables
        after editing <code>data/wallets.json</code>:
      </p>
      <CopyBlock
        code="python3 testdata/genwallets.py data/wallets.json targets/wallets_gen.go && gofmt -w targets/wallets_gen.go"
      />
      <Sources
        files={[
          { path: "README.md", note: "Downloads, quick start, source build" },
          { path: "packaging/Device-README.txt", note: "Officer sheet for the device" },
          { path: "packaging/PenDrive-README.txt", note: "Pen drive and Android" },
          { path: "packaging/Analyzer-README.txt", note: "Analyzer flags and OCR" },
        ]}
      />
    </div>
  );
}
