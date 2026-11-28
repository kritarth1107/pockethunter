//go:build !windows && !linux

package collect

func (c *Collector) collectLive() {
	c.liveNotes = append(c.liveNotes, "Live data not supported on this operating system yet")
}

func identifyPlatform(s *SystemInfo) {}
