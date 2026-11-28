package device

import (
	"encoding/hex"
	"errors"

	"github.com/kritarth1107/pockethunter/license"
)

// CheckLicense adds the device checks to a licence result: the device must
// pass the challenge, and a device licence must list it. It returns the
// device to use (nil if it failed the challenge).
func CheckLicense(st *license.Status, d *Device, findErr error) *Device {
	if d != nil {
		if err := d.Challenge(); err != nil {
			st.OK, st.Problem = false, err.Error()
			d.Show(-1, "DEVICE CHECK FAILED")
			d.Close()
			d = nil
		} else {
			st.Device = d.ID
		}
	}
	if !st.OK || st.Terms == nil || !st.Terms.DeviceLicense() {
		return d
	}
	switch {
	case d == nil:
		st.OK, st.Problem = false, "the PocketHunter collector device is not connected — plug it straight into the PC (not through a hub) and start again"
		if findErr != nil && !errors.Is(findErr, ErrNotFound) {
			st.Problem += " (" + findErr.Error() + ")"
		}
	case !st.Terms.AllowsDevice(hex.EncodeToString(d.Pub)):
		st.OK, st.Problem = false, "this licence is not issued for device "+d.ID
	case d.KeySrc != "efuse" && !st.Terms.AllowDevKeys:
		st.OK, st.Problem = false, "device "+d.ID+" has a prototype key, which this licence does not accept"
	}
	return d
}
