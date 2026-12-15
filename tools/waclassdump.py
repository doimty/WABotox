#!/usr/bin/env python3
"""class-dump style ObjC header exporter for decrypted WhatsApp (iOS 26.46.74) Mach-O binaries.

Handles chained fixups (DYLD_CHAINED_PTR_64, with isAuth binds), relative method lists
(with selector-reference slot indirection), ivars, properties, protocols, categories.
"""
import os
import re
import sys
import struct
import time
import hashlib

sys.path.insert(0, '/root/waapp')
from objcdump import MachO

SIMPLE = {
    'c': 'char', 'C': 'unsigned char', 's': 'short', 'S': 'unsigned short',
    'i': 'int', 'I': 'unsigned int', 'l': 'long', 'L': 'unsigned long',
    'q': 'long long', 'Q': 'unsigned long long',
    'f': 'float', 'd': 'double', 'D': 'long double', 'B': 'BOOL',
}


def _printable(s):
    if not s or len(s) > 1024:
        return False
    for ch in s:
        o = ord(ch)
        if o < 32 or o > 126:
            return False
    return True


class Enc:
    """Objective-C type encoding pretty-printer (subset of class-dump's approach)."""

    def __init__(self, text):
        self.s = text or ''
        self.i = 0
        self.n = len(self.s)

    def _skip_qual(self):
        while self.i < self.n and self.s[self.i] in 'rnNoORV':
            self.i += 1

    def _skip_digits(self):
        while self.i < self.n and (self.s[self.i].isdigit() or self.s[self.i] == '-'):
            self.i += 1

    def _skip_balanced(self, open_c, close_c):
        # self.i points at open_c
        depth = 0
        j = self.i
        while j < self.n:
            ch = self.s[j]
            if ch == '"':
                j += 1
                while j < self.n and self.s[j] != '"':
                    j += 1
            elif ch == open_c:
                depth += 1
            elif ch == close_c:
                depth -= 1
                if depth == 0:
                    j += 1
                    break
            j += 1
        self.i = j

    def parse(self):
        self._skip_qual()
        if self.i >= self.n:
            return '?'
        c = self.s[self.i]
        self.i += 1
        if c == 'v':
            return 'void'
        if c == '@':
            if self.i < self.n and self.s[self.i] == '"':
                j = self.s.find('"', self.i + 1)
                if j < 0:
                    j = self.n
                cls = self.s[self.i + 1:j]
                self.i = min(j + 1, self.n)
                if self.i < self.n and self.s[self.i] == '<':
                    self._skip_balanced('<', '>')
                if cls.startswith('<'):
                    return 'id'
                return cls + ' *'
            if self.i < self.n and self.s[self.i] == '?':
                self.i += 1
                if self.i < self.n and self.s[self.i] == '<':
                    self._skip_balanced('<', '>')
                return 'id'
            if self.i < self.n and self.s[self.i] == '<':
                self._skip_balanced('<', '>')
            return 'id'
        if c == '#':
            return 'Class'
        if c == ':':
            return 'SEL'
        if c == '*':
            return 'char *'
        if c == '?':
            return 'void *'
        if c == '^':
            inner = self.parse()
            return inner + ' *'
        if c in SIMPLE:
            return SIMPLE[c]
        if c == 'b':
            self._skip_digits()
            return 'unsigned int'
        if c in '{([':
            close = {'{': '}', '(': ')', '[': ']'}[c]
            # grab a name if present (up to '=' or close)
            j = self.i
            name = ''
            while j < self.n and self.s[j] not in '=' + close:
                name += self.s[j]
                j += 1
            self.i -= 1  # rewind to the open char for balanced skip
            self._skip_balanced(c, close)
            if c == '{':
                if name and name != '?':
                    return name
                return 'struct'
            if c == '(':
                if name and name != '?':
                    return 'union ' + name
                return 'union'
            # array
            return 'array'
        return c

    def decode(self):
        try:
            return self.parse()
        except Exception:
            return '?'


def sig_from_types(enc_string):
    """Return (return_type, [arg_types]) from an ObjC method type string."""
    if not enc_string:
        return ('id', [])
    e = Enc(enc_string)
    parts = []
    guard = 0
    while e.i < e.n and guard < 64:
        guard += 1
        e._skip_digits()
        if e.i >= e.n:
            break
        parts.append(e.parse())
        e._skip_digits()
    if not parts:
        return ('id', [])
    ret = parts[0]
    # parts[1] = self (@), parts[2] = _cmd (:)
    args = parts[3:] if len(parts) > 3 else []
    return (ret, args)


def fmt_arg(typ, idx):
    if typ.endswith('*'):
        return '(%s)arg%d' % (typ, idx)
    return '(%s)arg%d' % (typ, idx)


class Dumper:
    def __init__(self, path, label):
        self.path = path
        self.label = label
        self.m = MachO(path)
        self.b = self.m.b
        self.segs = [(vm, vm + vs) for (_n, vm, vs, _off, _fs) in self.m.segs]
        self._cstr = {}
        self._imp_cache = {}
        self._parse_imports()

    # ---- low level ----
    def in_img(self, addr):
        for lo, hi in self.segs:
            if lo <= addr < hi:
                return True
        return False

    def _parse_imports(self):
        self._imp = None
        o = self.m.fixups_off
        if not o:
            return
        ver, starts, imports, symbols, icount, ifmt, sfmt = struct.unpack_from('<7I', self.b, o)
        self._imp = (o, imports, symbols, icount, ifmt)

    def imp_name(self, ordinal):
        if self._imp is None:
            return 'import#%d' % ordinal
        if ordinal in self._imp_cache:
            return self._imp_cache[ordinal]
        o, imports, symbols, icount, ifmt = self._imp
        try:
            if ifmt == 1:
                e = struct.unpack_from('<I', self.b, o + imports + 4 * ordinal)[0]
                noff = e >> 9
            elif ifmt == 2:
                e = struct.unpack_from('<I', self.b, o + imports + 8 * ordinal)[0]
                noff = e >> 9
            else:
                noff = 0
            s = o + symbols + noff
            end = self.b.find(b'\0', s, s + 512)
            name = self.b[s:end].decode('utf-8', 'replace')
        except Exception:
            name = 'import#%d' % ordinal
        self._imp_cache[ordinal] = name
        return name

    def decode_raw(self, raw):
        """Decode a chained-fixup pointer word -> ('addr', vm) | ('bind', name) | None."""
        if raw == 0:
            return None
        if (raw >> 62) != 0:
            return ('bind', self.imp_name(raw & 0xFFFFFF))
        for mask in (0x7FFFFFFFFFF, 0xFFFFFFFFF, 0xFFFFFFFF):
            t = raw & mask
            for cand in (t, 0x100000000 + t):
                if self.in_img(cand):
                    return ('addr', cand)
            if t and self.in_img(t):
                return ('addr', t)
        hi8 = (raw >> 36) & 0xFF
        t = raw & 0xFFFFFFFFF
        if hi8:
            cand = t | (hi8 << 56)
            if self.in_img(cand):
                return ('addr', cand)
        return None

    def slot(self, vm):
        """Read a pointer slot and decode."""
        raw = self.m.read_u64(vm)
        if raw is None:
            return None
        return self.decode_raw(raw)

    def cstr(self, vm):
        if not vm:
            return None
        if vm in self._cstr:
            return self._cstr[vm]
        idx, _, _ = self.m.seg_index(vm)
        if idx is None:
            self._cstr[vm] = None
            return None
        o = self.m._foff(vm)
        e = self.b.find(b'\0', o, o + 1024)
        if e < 0:
            e = o
        try:
            s = self.b[o:e].decode('utf-8', 'replace')
        except Exception:
            s = None
        self._cstr[vm] = s
        return s

    def string_at_slot(self, slot_vm):
        """Resolve a slot holding a pointer (chained) to a C string."""
        if not slot_vm:
            return None
        d = self.slot(slot_vm)
        if d and d[0] == 'addr':
            s = self.cstr(d[1])
            if s is not None and _printable(s):
                return s
        # fall back: direct string at address (direct-selector form)
        s = self.cstr(slot_vm)
        if s is not None and _printable(s):
            return s
        return None

    # ---- method list ----
    def parse_methods(self, ml, limit=4000):
        if not ml:
            return []
        try:
            off = self.m._foff(ml)
            ents, cnt = struct.unpack_from('<II', self.b, off)
        except Exception:
            return []
        out = []
        if ents & 0x80000000:
            stride = ents & 0xFFFC or 0xC
            base = ml + 8
            for i in range(min(cnt, limit)):
                e = base + i * stride
                try:
                    eo = self.m._foff(e)
                    noff = struct.unpack_from('<i', self.b, eo)[0]
                    toff = struct.unpack_from('<i', self.b, eo + 4)[0]
                except Exception:
                    break
                name = self.string_at_slot(e + noff) if noff else None
                types = None
                if toff:
                    ta = e + 4 + toff
                    if self.in_img(ta):
                        ts = self.cstr(ta)
                        if ts is not None and _printable(ts):
                            types = ts
                if name:
                    out.append((name, types))
        else:
            stride = ents & 0xFFFC or 24
            base = ml + 8
            for i in range(min(cnt, limit)):
                e = base + i * stride
                name = self.string_at_slot(e)
                types = None
                if stride >= 16:
                    ts = None
                    d = self.slot(e + 8)
                    if d and d[0] == 'addr':
                        ts = self.cstr(d[1])
                    if ts is not None and _printable(ts):
                        types = ts
                if name:
                    out.append((name, types))
        return out

    # ---- ivars ----
    def parse_ivars(self, il):
        if not il:
            return []
        try:
            off = self.m._foff(il)
            ents, cnt = struct.unpack_from('<II', self.b, off)
        except Exception:
            return []
        if ents < 32 or ents > 256:
            return []
        out = []
        for i in range(min(cnt, 2000)):
            e = off + 8 + i * ents
            try:
                q0, q1, q2, align, size = struct.unpack_from('<QQQII', self.b, e)
            except Exception:
                break
            name = None
            d = self.decode_raw(q1)
            if d and d[0] == 'addr':
                s = self.cstr(d[1])
                if s is not None and _printable(s):
                    name = s
            typ = None
            d2 = self.decode_raw(q2)
            if d2 and d2[0] == 'addr':
                ts = self.cstr(d2[1])
                if ts is not None and _printable(ts) and ts:
                    typ = ts
            off_val = None
            d0 = self.decode_raw(q0)
            if d0 and d0[0] == 'addr':
                try:
                    off_val = struct.unpack_from('<I', self.b, self.m._foff(d0[1]))[0]
                except Exception:
                    off_val = None
            if name:
                out.append((name, typ, off_val, align, size))
        return out

    # ---- properties ----
    def parse_props(self, pl):
        if not pl:
            return []
        try:
            off = self.m._foff(pl)
            ents, cnt = struct.unpack_from('<II', self.b, off)
        except Exception:
            return []
        if ents < 16 or ents > 256:
            ents = 16
        out = []
        for i in range(min(cnt, 2000)):
            e = off + 8 + i * ents
            try:
                a, b = struct.unpack_from('<QQ', self.b, e)
            except Exception:
                break
            name = None
            for d in (self.decode_raw(a), None):
                if d and d[0] == 'addr':
                    s = self.cstr(d[1])
                    if s is not None and _printable(s):
                        name = s
                        break
            attr = None
            d2 = self.decode_raw(b)
            if d2 and d2[0] == 'addr':
                s = self.cstr(d2[1])
                if s is not None and _printable(s):
                    attr = s
            if name:
                out.append((name, attr))
        return out

    # ---- protocols ----
    def parse_protocols(self, pl):
        if not pl:
            return []
        try:
            off = self.m._foff(pl)
            cnt = struct.unpack_from('<Q', self.b, off)[0]
        except Exception:
            return []
        out = []
        for i in range(min(cnt, 100)):
            d = self.slot(pl + 8 + 8 * i)
            if not d or d[0] != 'addr':
                continue
            pt = d[1]
            d2 = self.slot(pt + 8)
            if d2 and d2[0] == 'addr':
                s = self.cstr(d2[1])
                if s is not None and _printable(s):
                    out.append(s)
        return out

    # ---- class core ----
    def class_name(self, cvm):
        try:
            data = self.m.decode(self.m.read_u64(cvm + 32))
            if not data:
                return None
            ro = data & ~0x7
            d = self.slot(ro + 24)
            if d and d[0] == 'addr':
                return self.cstr(d[1])
        except Exception:
            return None
        return None

    def ro_of(self, cvm):
        try:
            data = self.m.decode(self.m.read_u64(cvm + 32))
            if not data:
                return None
            return data & ~0x7
        except Exception:
            return None

    def super_name(self, cvm):
        try:
            raw = self.m.read_u64(cvm + 8)
        except Exception:
            return None
        d = self.decode_raw(raw)
        if not d:
            return None
        if d[0] == 'bind':
            s = d[1]
            for p in ('_OBJC_CLASS_$_', 'OBJC_CLASS_$_'):
                if s.startswith(p):
                    return s[len(p):]
            return s
        name = self.class_name(d[1])
        return name or 'id'

    def class_vm_by_name(self, name):
        # brute-force resolution helper (cache built by caller)
        return self._name_map.get(name)

    # ---- main dump ----
    def collect(self):
        addr, size, off, names = self.m.classes()
        self._clslist = (addr, size)
        self._name_map = {}
        for i in range(0, size, 8):
            cvm = self.m.resolve(addr + i)
            if not cvm:
                continue
            n = self.class_name(cvm)
            if n:
                self._name_map.setdefault(n, cvm)
        return self._name_map

    def class_header(self, cvm, name):
        ro = self.ro_of(cvm)
        if ro is None:
            return None
        try:
            sup = self.super_name(cvm)
            prots = self.parse_protocols(self.m.decode(self.m.read_u64(ro + 40)) if self.m.read_u64(ro + 40) else None)
            ivars = self.parse_ivars(self.m.decode(self.m.read_u64(ro + 48)) if self.m.read_u64(ro + 48) else None)
            props = self.parse_props(self.m.decode(self.m.read_u64(ro + 64)) if self.m.read_u64(ro + 64) else None)
            im = self.parse_methods(self.m.decode(self.m.read_u64(ro + 32)) if self.m.read_u64(ro + 32) else None)
            # metaclass = class methods
            cm = []
            try:
                isa = self.m.decode(self.m.read_u64(cvm))
                if isa:
                    md = self.m.decode(self.m.read_u64(isa + 32))
                    if md:
                        mro = md & ~0x7
                        mml = self.m.decode(self.m.read_u64(mro + 32))
                        if mml:
                            cm = self.parse_methods(mml)
            except Exception:
                cm = []
        except Exception:
            sup, prots, ivars, props, im, cm = ('id', [], [], [], [], [])

        lines = []
        lines.append('//')
        lines.append('//     %s' % name)
        lines.append('//     %s (26.46.74) — %s' % (self.label, os.path.basename(self.path)))
        lines.append('//     Generated by waclassdump.py — not official headers')
        lines.append('//')
        lines.append('#import <Foundation/Foundation.h>')
        lines.append('')
        head = '@interface %s' % name
        if sup:
            head += ' : %s' % sup
        if prots:
            head += ' <%s>' % ', '.join(prots)
        lines.append(head)
        if ivars:
            lines.append('{')
            for (iname, ityp, off_val, align, size) in ivars:
                ts = Enc(ityp).decode() if ityp else 'id'
                if ts.endswith('*'):
                    lines.append('    %s%s;' % (ts, iname))
                else:
                    lines.append('    %s %s;' % (ts, iname))
            lines.append('}')
        for (pname, attr) in props:
            lines.append(self.prop_line(pname, attr))
        for (sel, types) in im:
            lines.append(self.method_line('-', sel, types))
        for (sel, types) in cm:
            lines.append(self.method_line('+', sel, types))
        lines.append('@end')
        lines.append('')
        return '\n'.join(lines)

    def prop_line(self, pname, attr):
        typ = 'id'
        mods = []
        ivar = ''
        if attr:
            # split respecting quotes
            items = []
            cur = ''
            q = False
            for ch in attr:
                if ch == '"':
                    q = not q
                if ch == ',' and not q:
                    items.append(cur)
                    cur = ''
                else:
                    cur += ch
            items.append(cur)
            for it in items:
                if not it:
                    continue
                k = it[0]
                if k == 'T':
                    typ = Enc(it[1:]).decode()
                elif k == 'R':
                    mods.append('readonly')
                elif k == 'C':
                    mods.append('copy')
                elif k == '&':
                    mods.append('retain')
                elif k == 'N':
                    mods.append('nonatomic')
                elif k == 'W':
                    mods.append('weak')
                elif k == 'D':
                    mods.append('dynamic')
                elif k == 'G':
                    pass
                elif k == 'S':
                    pass
                elif k == 'V':
                    ivar = it[1:]
        order = []
        if 'nonatomic' in mods:
            order.append('nonatomic')
        for m in ('copy', 'retain', 'weak', 'dynamic'):
            if m in mods:
                order.append(m)
        if 'readonly' in mods:
            order.append('readonly')
        pre = ''
        if order:
            pre = '(%s) ' % ', '.join(order)
        if typ.endswith('*'):
            decl = '%s%s' % (typ, pname)
        else:
            decl = '%s %s' % (typ, pname)
        return '@property %s%s;' % (pre, decl)

    def method_line(self, kind, sel, types):
        ret, args = sig_from_types(types)
        if ':' not in sel:
            return '%s (%s)%s;' % (kind, ret, sel)
        pieces = sel.split(':')
        out = '%s (%s)' % (kind, ret)
        for i, piece in enumerate(pieces[:-1]):
            at = args[i] if i < len(args) else 'id'
            out += '%s:%s ' % (piece, fmt_arg(at, i + 1))
        return out.rstrip() + ';'

    # ---- categories ----
    def collect_categories(self):
        out = []
        for key in (('__DATA_CONST', '__objc_catlist'), ('__DATA', '__objc_catlist')):
            if key not in self.m.sects:
                continue
            addr, size, off = self.m.sects[key]
            for j in range(0, size, 8):
                cp = self.m.resolve(addr + j)
                if not cp:
                    continue
                try:
                    cname = None
                    d = self.decode_raw(self.m.read_u64(cp))
                    if d and d[0] == 'addr':
                        s = self.cstr(d[1])
                        if s is not None and _printable(s):
                            cname = s
                    # class ref
                    clsname = None
                    dcls = self.decode_raw(self.m.read_u64(cp + 8))
                    if dcls:
                        if dcls[0] == 'bind':
                            s = dcls[1]
                            for p in ('_OBJC_CLASS_$_', 'OBJC_CLASS_$_'):
                                if s.startswith(p):
                                    s = s[len(p):]
                            clsname = s
                        else:
                            clsname = self.class_name(dcls[1])
                    m_inst = self.parse_methods(self.m.decode(self.m.read_u64(cp + 16)) if self.m.read_u64(cp + 16) else None) if cp + 16 < 0 else []
                    m_cls = self.parse_methods(self.m.decode(self.m.read_u64(cp + 24)) if self.m.read_u64(cp + 24) else None) if cp + 24 < 0 else []
                    pl = self.m.decode(self.m.read_u64(cp + 32)) if self.m.read_u64(cp + 32) else None
                    prots = self.parse_protocols(pl)
                    props = self.parse_props(self.m.decode(self.m.read_u64(cp + 40)) if self.m.read_u64(cp + 40) else None) if cp + 40 < 0 else []
                except Exception:
                    continue
                out.append((clsname, cname, m_inst, m_cls, prots, props))
        return out

    def cat_block(self, cls, cname, m_inst, m_cls, prots, props):
        lines = ['@interface %s (%s)' % (cls, cname or '')]
        if prots:
            lines[0] += ' <%s>' % ', '.join(prots)
        for (pname, attr) in props:
            lines.append(self.prop_line(pname, attr))
        for (sel, types) in m_inst:
            lines.append(self.method_line('-', sel, types))
        for (sel, types) in m_cls:
            lines.append(self.method_line('+', sel, types))
        lines.append('@end')
        return '\n'.join(lines)


def safe_name(n):
    return re.sub(r'[^A-Za-z0-9_.+\-]', '_', n)


def dump_binary(path, outdir, label, limit=None, verbose=True):
    t0 = time.time()
    d = Dumper(path, label)
    nmap = d.collect()
    if verbose:
        print('%s: %d classes (%.1fs)' % (label, len(nmap), time.time() - t0), flush=True)
    os.makedirs(outdir, exist_ok=True)
    index = []
    used = set()
    byname = {}
    n = 0
    for name, cvm in nmap.items():
        if limit and n >= limit:
            break
        base = safe_name(name)
        if len(base) > 180:
            base = base[:180] + '_' + hashlib.md5(name.encode('utf-8', 'replace')).hexdigest()[:8]
        fn = base + '.h'
        k = 2
        while fn in used:
            fn = '%s_%d.h' % (base, k)
            k += 1
        used.add(fn)
        byname[name] = fn
        try:
            txt = d.class_header(cvm, name)
        except Exception as ex:
            txt = None
        if not txt:
            continue
        with open(os.path.join(outdir, fn), 'w', encoding='utf-8') as f:
            f.write(txt)
        index.append((name, fn))
        n += 1
        if verbose and n % 2000 == 0:
            print('  dumped %d (%.0fs)' % (n, time.time() - t0), flush=True)
    # categories
    try:
        cats = d.collect_categories()
    except Exception:
        cats = []
    unmatched = []
    cappend = 0
    for (cls, cname, mi, mc, pr, pp) in cats:
        block = d.cat_block(cls or 'UnknownClass', cname, mi, mc, pr, pp)
        target = None
        if cls and cls in byname:
            fn = os.path.join(outdir, byname[cls])
            if os.path.exists(fn):
                target = fn
        if target:
            with open(target, 'a', encoding='utf-8') as f:
                f.write('\n// Category %s\n%s\n' % (cname or '', block))
            cappend += 1
        else:
            unmatched.append('// Category %s (%s)\n%s\n' % (cname or '', cls or '?', block))
    if unmatched:
        with open(os.path.join(outdir, '_categories_other.h'), 'w', encoding='utf-8') as f:
            f.write('\n'.join(unmatched))
    with open(os.path.join(outdir, '_index.tsv'), 'w', encoding='utf-8') as f:
        f.write('# class\tsuper\tfile\n')
        for name, fn in sorted(index):
            try:
                cvm = nmap[name]
                sup = d.super_name(cvm) or ''
            except Exception:
                sup = ''
            f.write('%s\t%s\t%s\n' % (name, sup, fn))
    if verbose:
        print('%s: wrote %d class headers, %d categories appended, %d unmatched (%.0fs)' % (
            label, n, cappend, len(unmatched), time.time() - t0), flush=True)
    return n, len(cats)


if __name__ == '__main__':
    mode = sys.argv[1] if len(sys.argv) > 1 else 'test'
    if mode == 'test':
        d = Dumper('/root/waapp/WA.bin', 'WhatsApp')
        nmap = d.collect()
        for k in ('WAChatBarReadOnlyView', 'WABloksAIAssetSpecifier'):
            cvm = nmap.get(k)
            print('==== %s ====' % k)
            print(d.class_header(cvm, k)[:4000] if cvm else 'NOT FOUND')
    elif mode == 'dump':
        out = sys.argv[2] if len(sys.argv) > 2 else '/var/minis/shared/wa-headers-26.46.74'
        which = sys.argv[3] if len(sys.argv) > 3 else 'all'
        if which in ('all', 'wa'):
            dump_binary('/root/waapp/WA.bin', out + '/WhatsApp', 'WhatsApp')
        if which in ('all', 'sm'):
            dump_binary('/root/waapp/SM.bin', out + '/SharedModules', 'SharedModules')
        if which in ('all', 'cl'):
            dump_binary('/var/minis/shared/wa-dump/Payload/WhatsApp.app/Frameworks/CommonLibrary.framework/CommonLibrary',
                        out + '/CommonLibrary', 'CommonLibrary')
