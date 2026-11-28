package hive

import (
	"encoding/binary"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// Builder makes small, valid registry hive files. It is used to create test
// fixtures (simulated offline Windows disks); PocketHunter never writes to
// evidence.
type Builder struct {
	root *bnode
	when time.Time
}

type bnode struct {
	name   string
	subs   map[string]*bnode
	values []bvalue
}

type bvalue struct {
	name string
	typ  uint32
	data []byte
}

// Registry value types.
const (
	SZ       = 1
	ExpandSZ = 2
	Binary   = 3
	DWord    = 4
	MultiSZ  = 7
	QWord    = 11
)

// NewBuilder starts an empty hive whose keys carry the given time.
func NewBuilder(when time.Time) *Builder {
	return &Builder{root: &bnode{name: "ROOT", subs: map[string]*bnode{}}, when: when}
}

func (b *Builder) key(path string) *bnode {
	n := b.root
	for _, part := range strings.Split(path, `\`) {
		if part == "" {
			continue
		}
		c := n.subs[strings.ToLower(part)]
		if c == nil {
			c = &bnode{name: part, subs: map[string]*bnode{}}
			n.subs[strings.ToLower(part)] = c
		}
		n = c
	}
	return n
}

// Key makes sure a key exists.
func (b *Builder) Key(path string) { b.key(path) }

// Set adds a value: string, []string, uint32, uint64 or []byte.
func (b *Builder) Set(path, name string, v any) {
	n := b.key(path)
	var val bvalue
	switch x := v.(type) {
	case string:
		val = bvalue{name, SZ, utf16z(x)}
	case []string:
		var d []byte
		for _, s := range x {
			d = append(d, utf16z(s)...)
		}
		val = bvalue{name, MultiSZ, append(d, 0, 0)}
	case uint32:
		d := make([]byte, 4)
		binary.LittleEndian.PutUint32(d, x)
		val = bvalue{name, DWord, d}
	case int:
		d := make([]byte, 4)
		binary.LittleEndian.PutUint32(d, uint32(x))
		val = bvalue{name, DWord, d}
	case uint64:
		d := make([]byte, 8)
		binary.LittleEndian.PutUint64(d, x)
		val = bvalue{name, QWord, d}
	case []byte:
		val = bvalue{name, Binary, x}
	default:
		panic("hive.Set: unsupported type")
	}
	n.values = append(n.values, val)
}

func utf16z(s string) []byte {
	u := utf16.Encode([]rune(s))
	d := make([]byte, 0, 2*len(u)+2)
	for _, c := range u {
		d = binary.LittleEndian.AppendUint16(d, c)
	}
	return append(d, 0, 0)
}

type cells struct{ buf []byte }

// alloc adds a cell with payload p and returns its offset (relative to the
// first hive bin).
func (c *cells) alloc(p []byte) uint32 {
	size := (len(p) + 4 + 7) &^ 7
	off := uint32(32 + len(c.buf))
	cell := make([]byte, size)
	binary.LittleEndian.PutUint32(cell, uint32(-int32(size)))
	copy(cell[4:], p)
	c.buf = append(c.buf, cell...)
	return off
}

func (c *cells) patch(off uint32, at int, v uint32) {
	binary.LittleEndian.PutUint32(c.buf[int(off)-32+4+at:], v)
}

// Bytes returns the hive file.
func (b *Builder) Bytes() []byte {
	c := &cells{}
	ft := uint64(b.when.UnixNano()/100) + 116444736000000000
	var write func(n *bnode, parent uint32, root bool) uint32
	write = func(n *bnode, parent uint32, root bool) uint32 {
		nk := make([]byte, 76+len(n.name))
		copy(nk, "nk")
		flags := uint16(0x20) // ASCII name
		if root {
			flags |= 0x0C // hive entry, no delete
		}
		binary.LittleEndian.PutUint16(nk[2:], flags)
		binary.LittleEndian.PutUint64(nk[4:], ft)
		binary.LittleEndian.PutUint32(nk[16:], parent)
		binary.LittleEndian.PutUint32(nk[20:], uint32(len(n.subs)))
		binary.LittleEndian.PutUint32(nk[28:], 0xFFFFFFFF) // subkey list (set below)
		binary.LittleEndian.PutUint32(nk[32:], 0xFFFFFFFF) // volatile list
		binary.LittleEndian.PutUint32(nk[36:], uint32(len(n.values)))
		binary.LittleEndian.PutUint32(nk[40:], 0xFFFFFFFF) // value list (set below)
		binary.LittleEndian.PutUint32(nk[44:], 0xFFFFFFFF) // security
		binary.LittleEndian.PutUint32(nk[48:], 0xFFFFFFFF) // class name
		binary.LittleEndian.PutUint16(nk[72:], uint16(len(n.name)))
		copy(nk[76:], n.name)
		self := c.alloc(nk)

		if len(n.values) > 0 {
			var offs []uint32
			for _, v := range n.values {
				vk := make([]byte, 20+len(v.name))
				copy(vk, "vk")
				binary.LittleEndian.PutUint16(vk[2:], uint16(len(v.name)))
				if len(v.data) <= 4 {
					binary.LittleEndian.PutUint32(vk[4:], uint32(len(v.data))|0x80000000)
					copy(vk[8:12], v.data)
				} else {
					d := c.alloc(v.data)
					binary.LittleEndian.PutUint32(vk[4:], uint32(len(v.data)))
					binary.LittleEndian.PutUint32(vk[8:], d)
				}
				binary.LittleEndian.PutUint32(vk[12:], v.typ)
				binary.LittleEndian.PutUint16(vk[16:], 1) // ASCII name
				copy(vk[20:], v.name)
				offs = append(offs, c.alloc(vk))
			}
			list := make([]byte, 4*len(offs))
			for i, o := range offs {
				binary.LittleEndian.PutUint32(list[4*i:], o)
			}
			c.patch(self, 40, c.alloc(list))
		}
		if len(n.subs) > 0 {
			names := make([]string, 0, len(n.subs))
			for k := range n.subs {
				names = append(names, k)
			}
			sort.Slice(names, func(i, j int) bool { return strings.ToUpper(names[i]) < strings.ToUpper(names[j]) })
			lh := make([]byte, 4+8*len(names))
			copy(lh, "lh")
			binary.LittleEndian.PutUint16(lh[2:], uint16(len(names)))
			for i, k := range names {
				child := write(n.subs[k], self, false)
				var hash uint32
				for _, r := range strings.ToUpper(n.subs[k].name) {
					hash = hash*37 + uint32(r)
				}
				binary.LittleEndian.PutUint32(lh[4+8*i:], child)
				binary.LittleEndian.PutUint32(lh[8+8*i:], hash)
			}
			c.patch(self, 28, c.alloc(lh))
		}
		return self
	}
	rootOff := write(b.root, 0xFFFFFFFF, true)

	binSize := (32 + len(c.buf) + 4095) &^ 4095
	bin := make([]byte, binSize)
	copy(bin, "hbin")
	binary.LittleEndian.PutUint32(bin[8:], uint32(binSize))
	copy(bin[32:], c.buf)
	if free := binSize - 32 - len(c.buf); free > 0 { // one free cell fills the rest
		binary.LittleEndian.PutUint32(bin[32+len(c.buf):], uint32(free))
	}

	base := make([]byte, 4096)
	copy(base, "regf")
	binary.LittleEndian.PutUint32(base[4:], 1)
	binary.LittleEndian.PutUint32(base[8:], 1)
	binary.LittleEndian.PutUint64(base[12:], ft)
	binary.LittleEndian.PutUint32(base[20:], 1) // major
	binary.LittleEndian.PutUint32(base[24:], 5) // minor
	binary.LittleEndian.PutUint32(base[32:], 1) // format
	binary.LittleEndian.PutUint32(base[36:], rootOff)
	binary.LittleEndian.PutUint32(base[40:], uint32(binSize))
	binary.LittleEndian.PutUint32(base[44:], 1)
	var sum uint32
	for i := 0; i < 508; i += 4 {
		sum ^= binary.LittleEndian.Uint32(base[i:])
	}
	if sum == 0 {
		sum = 1
	} else if sum == 0xFFFFFFFF {
		sum = 0xFFFFFFFE
	}
	binary.LittleEndian.PutUint32(base[508:], sum)
	return append(base, bin...)
}

// WriteFile writes the hive to path.
func (b *Builder) WriteFile(path string) error { return os.WriteFile(path, b.Bytes(), 0o644) }
