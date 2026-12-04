"""Tiny local lab services (loopback only) so Nmap has something to enumerate.
 8080 -> HTTP, 2121 -> fake FTP banner, 2222 -> fake SSH banner"""
import socket, threading, http.server, socketserver, sys
def banner(port, text):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("127.0.0.1",port)); s.listen(50)
    while True:
        c,_=s.accept()
        try: c.sendall(text); c.settimeout(1); c.recv(256)
        except Exception: pass
        c.close()
threading.Thread(target=banner,args=(2121,b"220 ProFTPD 1.3.5 Server ready.\r\n"),daemon=True).start()
threading.Thread(target=banner,args=(2222,b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"),daemon=True).start()
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self,*a): pass
socketserver.TCPServer.allow_reuse_address=True
socketserver.TCPServer(("127.0.0.1",8080),H).serve_forever()
