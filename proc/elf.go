// Copyright (c) the tamago-ec2 authors
// SPDX-License-Identifier: BSD-3-Clause

package proc

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// segment is one loadable part of a service image.
type segment struct {
	addr  uint64 // where it must appear
	data  []byte // its bytes in the file
	size  uint64 // its size in memory; the part beyond data is zero
	write bool
	exec  bool
}

// image is what the loader takes from an ELF file.
type image struct {
	entry    uint64
	segments []segment
}

const (
	elfHeaderSize  = 64
	elfProgramSize = 56
	elfLoad        = 1 // PT_LOAD
	elfFlagExec    = 1
	elfFlagWrite   = 2
	// A linker bug must not make the loader walk a huge table.
	elfMaxPrograms = 64
)

// parseELF reads the headers of a statically linked x86-64 executable. It
// checks that the file is well-formed; whether its addresses suit the
// service's memory is for the caller to decide.
func parseELF(file []byte) (*image, error) {
	if len(file) < elfHeaderSize {
		return nil, errors.New("proc: image is shorter than an ELF header")
	}
	le := binary.LittleEndian
	switch {
	case string(file[:4]) != "\x7fELF":
		return nil, errors.New("proc: image is not an ELF file")
	case file[4] != 2 || file[5] != 1:
		return nil, errors.New("proc: image is not 64-bit little-endian")
	case le.Uint16(file[16:]) != 2:
		return nil, errors.New("proc: image is not a statically positioned executable")
	case le.Uint16(file[18:]) != 62:
		return nil, errors.New("proc: image is not for x86-64")
	}
	img := &image{entry: le.Uint64(file[24:])}
	phoff := le.Uint64(file[32:])
	phentsize := uint64(le.Uint16(file[54:]))
	phnum := uint64(le.Uint16(file[56:]))
	if phentsize != elfProgramSize || phnum == 0 || phnum > elfMaxPrograms {
		return nil, fmt.Errorf("proc: image has %d program headers of %d bytes", phnum, phentsize)
	}
	if phoff > uint64(len(file)) || phnum*elfProgramSize > uint64(len(file))-phoff {
		return nil, errors.New("proc: image's program headers lie outside the file")
	}
	for i := uint64(0); i < phnum; i++ {
		ph := file[phoff+i*elfProgramSize:][:elfProgramSize]
		if le.Uint32(ph[0:]) != elfLoad {
			continue
		}
		flags := le.Uint32(ph[4:])
		offset, addr := le.Uint64(ph[8:]), le.Uint64(ph[16:])
		filesz, memsz := le.Uint64(ph[32:]), le.Uint64(ph[40:])
		if memsz == 0 {
			continue
		}
		if filesz > memsz || offset > uint64(len(file)) || filesz > uint64(len(file))-offset {
			return nil, fmt.Errorf("proc: image segment %d lies outside the file", i)
		}
		if addr+memsz < addr {
			return nil, fmt.Errorf("proc: image segment %d wraps around", i)
		}
		img.segments = append(img.segments, segment{
			addr:  addr,
			data:  file[offset : offset+filesz],
			size:  memsz,
			write: flags&elfFlagWrite != 0,
			exec:  flags&elfFlagExec != 0,
		})
	}
	if len(img.segments) == 0 {
		return nil, errors.New("proc: image has nothing to load")
	}
	return img, nil
}
