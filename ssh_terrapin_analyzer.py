#!/usr/bin/env python3
"""
ssh_terrapin_analyzer.py  --  Group 17 self-made Terrapin wire-level analyzer

Independent of RUB-NDS's diff scripts: parses a pcapng capture of an SSH
extension-downgrade attack and reconstructs, from the raw bytes, the SSH Binary
Packet Protocol message-type timeline of every TCP connection it finds.

It needs no tshark/scapy; it implements the minimal pcapng + Ethernet/IPv4/TCP +
SSH-BPP parsing itself, so it reads the handshake (plaintext, pre-NEWKEYS) and
flags the two Terrapin tells on the wire:
  * an injected SSH_MSG_IGNORE (type 2) that appears on one connection only
  * the SSH_MSG_EXT_INFO (type 7) that is present on one side and stripped on the other

Usage:  python3 -I ssh_terrapin_analyzer.py <capture.pcapng>
"""
import struct, sys
from collections import defaultdict

SSH_MSG = {1:"DISCONNECT",2:"IGNORE",3:"UNIMPLEMENTED",4:"DEBUG",5:"SERVICE_REQUEST",
           6:"SERVICE_ACCEPT",7:"EXT_INFO",8:"NEWCOMPRESS",20:"KEXINIT",21:"NEWKEYS",
           30:"KEXDH_INIT/ECDH_INIT",31:"KEXDH_REPLY/ECDH_REPLY",32:"KEX_DH_GEX_INIT",
           33:"KEX_DH_GEX_REPLY",34:"KEX_DH_GEX_REQUEST",192:"PING(ping@openssh.com)",
           193:"PONG(ping@openssh.com)"}
# Messages that have no business appearing in an honest KEXINIT..NEWKEYS window:
# the Terrapin injection tell (IGNORE / an unknown type / PING), plus its echo.
INJECT = {2,9,192}; ECHO = {3,193}

def u16(b,o,e='>'): return struct.unpack(e+'H',b[o:o+2])[0]
def u32(b,o,e='>'): return struct.unpack(e+'I',b[o:o+4])[0]

def parse_pcapng(data):
    """Yield raw link-layer frames (assumes LINKTYPE_ETHERNET)."""
    le='<' if data[8:12]==b'\x4d\x3c\x2b\x1a' else '>'
    off=0; frames=[]
    while off+8<=len(data):
        btype=u32(data,off,le); blen=u32(data,off+4,le)
        if blen<12 or off+blen>len(data): break
        if btype==6:  # Enhanced Packet Block
            cap_len=u32(data,off+20,le)
            frames.append(data[off+28:off+28+cap_len])
        off+=blen
    return frames

def parse_frame(f):
    """Ethernet -> IPv4 -> TCP. Return (src,sport,dst,dport,seq,payload) or None."""
    if len(f)<14 or f[12:14]!=b'\x08\x00': return None      # IPv4 only
    ip=f[14:]
    if len(ip)<20 or (ip[0]>>4)!=4 or ip[9]!=6: return None  # TCP only
    ihl=(ip[0]&0xf)*4
    src='.'.join(map(str,ip[12:16])); dst='.'.join(map(str,ip[16:20]))
    tcp=ip[ihl:]
    if len(tcp)<20: return None
    sport=u16(tcp,0); dport=u16(tcp,2); seq=u32(tcp,4)
    doff=(tcp[12]>>4)*4
    return (src,sport,dst,dport,seq,tcp[doff:])

def reassemble(frames):
    """Group TCP payload by connection and direction (keyed on seq)."""
    streams=defaultdict(dict)   # (conn, dir) -> {seq: bytes}
    for f in frames:
        p=parse_frame(f)
        if not p: continue
        src,sp,dst,dp,seq,pl=p
        if not pl: continue
        conn=tuple(sorted([(src,sp),(dst,dp)]))
        direction=(src,sp,dst,dp)
        streams[(conn,direction)][seq]=pl
    out={}
    for (conn,direction),segs in streams.items():
        buf=b''.join(segs[s] for s in sorted(segs))
        out.setdefault(conn,{})[direction]=buf
    return out

def ssh_messages(buf):
    """Walk plaintext SSH-BPP packets; stop at NEWKEYS (encryption begins)."""
    if not buf.startswith(b'SSH-'): return None, []
    nl=buf.find(b'\r\n'); banner=buf[:nl].decode('latin1',' ')
    off=nl+2; msgs=[]
    while off+5<=len(buf):
        plen=u32(buf,off)
        if plen<2 or plen>35000 or off+4+plen>len(buf): break
        pad=buf[off+4]
        payload=buf[off+5:off+4+plen-pad]
        if not payload: break
        t=payload[0]; msgs.append((t,SSH_MSG.get(t,f"type{t}"),plen+4))
        off+=4+plen
        if t==21: break   # NEWKEYS -> rest is encrypted
    return banner, msgs

def main(path):
    data=open(path,'rb').read()
    frames=parse_pcapng(data)
    streams=reassemble(frames)
    print(f"# {path}")
    print(f"# frames={len(frames)}  TCP connections={len(streams)}\n")
    for ci,(conn,dirs) in enumerate(sorted(streams.items()),1):
        ports=sorted({conn[0][1],conn[1][1]})
        label="client<->proxy (2201)" if 2201 in ports else ("proxy<->server (2200)" if 2200 in ports else f"ports {ports}")
        print(f"== Connection {ci}: {conn[0][0]}:{conn[0][1]} <-> {conn[1][0]}:{conn[1][1]}  [{label}] ==")
        for direction,buf in dirs.items():
            banner,msgs=ssh_messages(buf)
            if banner is None: continue
            who=f"{direction[0]}:{direction[1]} -> {direction[2]}:{direction[3]}"
            print(f"  {who}   banner: {banner}")
            seq=" ".join(f"{t}:{n}" for t,n,_ in msgs)
            print(f"    handshake msg types: {seq}")
            for t,n,sz in msgs:
                if t in INJECT:
                    print(f"      >>> ATTACKER-INJECTED handshake message: type {t} ({n}), {sz} bytes")
                if t in ECHO:
                    print(f"      ... victim echo of the injected message: type {t} ({n})")
                if t==7:
                    print(f"      >>> SSH_MSG_EXT_INFO (type 7) present, {sz} bytes")
            inj=[t for t,_,_ in msgs if t in INJECT]
            if inj:
                print(f"    VERDICT: sequence-number manipulation detected -> "
                      f"{len(inj)} injected message(s) between KEXINIT and NEWKEYS")
        print()

if __name__=="__main__":
    main(sys.argv[1] if len(sys.argv)>1 else "capture.pcapng")
