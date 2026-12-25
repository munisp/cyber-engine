"""Offline packet evidence. Only a generated single marker is processed."""
import json
import struct

from cyberengine.store import now
from cyberengine.collect import normalize
from scripts.lab import require


def packet():
    # One UDP datagram between documentation addresses. No packet is transmitted.
    marker = b'LAB-RECEIPT'
    udp = struct.pack('!HHHH',50000,50100,len(marker)+8,0) + marker
    ipv4 = struct.pack('!BBHHHBBH4s4s',69,0,20+len(udp),1,0,64,17,0,
                       bytes([192,0,2,1]),bytes([192,0,2,2]))
    total = sum(struct.unpack('!10H',ipv4))
    while total>>16:
        total = (total & 65535) + (total>>16)
    ipv4 = ipv4[:10] + struct.pack('!H',65535-total) + ipv4[12:]
    frame = bytes.fromhex('0200000000020200000000010800') + ipv4 + udp
    return (struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
            + struct.pack('<IIII',now(),0,len(frame),len(frame)) + frame)


def offline(lab):
    directory = lab.root/'sensor'
    directory.mkdir()
    (directory/'input.pcap').write_bytes(packet())
    (directory/'marker.rules').write_text(
        'alert udp any any -> any 50100 (msg:"Synthetic receipt"; content:"LAB-RECEIPT"; sid:1000001;)\n')
    (directory/'offline.yaml').write_text('''%YAML 1.1
---
unix-command:
  enabled: no
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types: [alert]
''')
    lab.run(['suricata','--runmode','single','-c','offline.yaml','-r','input.pcap',
             '-S','marker.rules','-l','.'],cwd=directory)
    alert, = [json.loads(line) for line in (directory/'eve.json').read_text().splitlines()]
    require(alert['alert']['signature_id']==1000001,'sensor marker')
    install = lab.home/'debs/opt/zeek'
    share = install/'share/zeek'
    paths = [share,share/'policy',share/'base',share/'builtin-plugins']
    lab.run([install/'bin/zeek','-r','input.pcap','LogAscii::use_json=T'],
            dict(ZEEKPATH=':'.join(map(str,paths))),cwd=directory)
    conn, = (directory/'conn.log').read_text().splitlines()
    flow = json.loads(conn)
    require(flow['orig_pkts']==1 and flow['id.resp_p']==50100,'Zeek marker')
    return [normalize('suricata',alert,'app',peer='web'),normalize('zeek',flow,'app',peer='web')]
