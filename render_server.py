import base64
import hashlib
import os
import socket
import struct
import threading
import uuid

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

UUID = os.environ.get("VPN_UUID", "cbdb2f26-4890-4033-98af-f81acd6d9a63")
PORT = int(os.environ.get("PORT", "8080"))
BLOCKED = {25, 465, 587}


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            raise EOFError("closed")
        buf += d
    return buf


def ws_recv(sock):
    b1, b2 = recv_exact(sock, 2)
    op = b1 & 0x0F
    masked = b2 & 0x80
    n = b2 & 0x7F
    if n == 126:
        n = struct.unpack(">H", recv_exact(sock, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", recv_exact(sock, 8))[0]
    mask = recv_exact(sock, 4) if masked else None
    data = recv_exact(sock, n) if n else b""
    if mask:
        data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
    if op == 0x8:
        raise EOFError("close")
    if op in (0x9, 0xA):
        return b""
    return data


def ws_send(sock, data, opcode=0x2):
    n = len(data)
    hdr = bytes([0x80 | opcode])
    if n < 126:
        hdr += bytes([n])
    elif n < 65536:
        hdr += bytes([126]) + struct.pack(">H", n)
    else:
        hdr += bytes([127]) + struct.pack(">Q", n)
    sock.sendall(hdr + data)


def parse_vless(first):
    if len(first) < 1 + 16 + 1 + 1 + 2 + 1 or first[0] != 0:
        raise ValueError("bad vless version")
    uid = str(uuid.UUID(bytes=first[1:17]))
    p = 17
    addon_len = first[p]
    p += 1 + addon_len
    cmd = first[p]
    p += 1
    port = struct.unpack(">H", first[p:p + 2])[0]
    p += 2
    atyp = first[p]
    p += 1
    if atyp == 1:
        host = socket.inet_ntoa(first[p:p + 4])
        p += 4
    elif atyp == 3:
        ln = first[p]
        p += 1
        host = first[p:p + ln].decode("ascii")
        p += ln
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, first[p:p + 16])
        p += 16
    else:
        raise ValueError("bad atyp")
    return uid, cmd, host, port, first[p:]


def close_both(*socks):
    for s in socks:
        try:
            s.close()
        except Exception:
            pass


def pump_target_to_ws(target, ws):
    try:
        while True:
            d = target.recv(32768)
            if not d:
                break
            ws_send(ws, d)
    except Exception:
        pass
    finally:
        close_both(target, ws)


def pump_ws_to_target(ws, target):
    try:
        while True:
            d = ws_recv(ws)
            if not d:
                continue
            target.sendall(d)
    except Exception:
        pass
    finally:
        close_both(target, ws)


def handle(conn):
    try:
        conn.settimeout(15)
        req = b""
        while b"\r\n\r\n" not in req:
            chunk = conn.recv(4096)
            if not chunk:
                return
            req += chunk
            if len(req) > 65536:
                return
        line = req.split(b"\r\n", 1)[0]
        if line.startswith(b"GET /health"):
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            return
        if b"upgrade: websocket" not in req.lower():
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        key = b""
        for line in req.split(b"\r\n"):
            if line.lower().startswith(b"sec-websocket-key:"):
                key = line.split(b":", 1)[1].strip()
                break
        accept = base64.b64encode(hashlib.sha1(key + WS_GUID.encode()).digest()).decode()
        conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                      "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())
        first = ws_recv(conn)
        uid, cmd, host, port, payload = parse_vless(first)
        if uid.replace("-", "").lower() != UUID.replace("-", "").lower():
            print("AUTH_REJECT", uid, flush=True)
            return
        if port in BLOCKED:
            print("PORT_BLOCKED", host, port, flush=True)
            return
        print("TUNNEL", host, port, flush=True)
        target = socket.create_connection((host, port), timeout=12)
        target.settimeout(None)
        if payload:
            target.sendall(payload)
        conn.settimeout(None)
        t1 = threading.Thread(target=pump_target_to_ws, args=(target, conn), daemon=True)
        t2 = threading.Thread(target=pump_ws_to_target, args=(conn, target), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except Exception as e:
        print("SRV_ERR", type(e).__name__, str(e), flush=True)
    finally:
        print("DONE", flush=True)
        try:
            conn.close()
        except Exception:
            pass


def main():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(128)
    print("RENDER_VPN_SERVER :%d UUID=%s" % (PORT, UUID), flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
