#!/usr/bin/env python3
"""List the boot settings (BCD) that can stop a VM before Windows starts. usage: bcd.py <BCD file>"""
import sys
import hivex

NAMES = {'16000010': 'boot debugger', '260000a0': 'kernel debugger', '15000011': 'debugger type', '15000013': 'debugger serial port', '250000f0': 'hypervisor launch', '25000080': 'safe mode',
         '16000048': 'no integrity checks', '16000049': 'test signing', '25000020': 'NX policy', '250000c2': 'boot menu policy', '25000004': 'timeout', '26000022': 'WinPE', '25000061': 'number of processors',
         '26000051': 'physical APIC', '260000f2': 'hypervisor debugger', '26000006': 'resume from hibernation', '22000002': 'system root', '21000001': 'OS device', '12000004': 'description'}
h = hivex.Hivex(sys.argv[1])
objs = next(c for c in h.node_children(h.root()) if h.node_name(c).lower() == 'objects')
print('Boot settings (BCD):')
for o in h.node_children(objs):
    for el in (e for c in h.node_children(o) if h.node_name(c).lower() == 'elements' for e in h.node_children(c)):
        n = h.node_name(el).lower()
        if n not in NAMES or n in ('21000001',):
            continue
        for v in h.node_values(el):
            t, d = h.value_value(v)
            val = d.decode('utf-16-le', 'replace').rstrip('\0') if t in (1, 2) else d[:8].hex()
            print(f'  {h.node_name(o)[:9]} {NAMES[n]}: {val}')
