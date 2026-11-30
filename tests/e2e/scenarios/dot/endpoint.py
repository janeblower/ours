import socketserver,ssl,struct,sys
sys.path.insert(0,"/e2e/bin")
from dns import answer
kind=sys.argv[1]
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/dns-server.pem","/tmp/dns-server.key")
ctx.set_alpn_protocols(["http/1.1"])
def exact(s,n):
    out=b""
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b:raise EOFError()
        out+=b
    return out
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        with ctx.wrap_socket(self.request,server_side=True) as s:
            try:
                while True:
                    n=struct.unpack("!H",exact(s,2))[0]
                    raw=answer(exact(s,n))
                    s.sendall(struct.pack("!H",len(raw))+raw)
            except (EOFError,OSError):pass
if kind=="dot":
    class Server(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
    Server(("203.0.113.10",8853),Handler).serve_forever()
else:
    sys.path.insert(0,"/tmp")
    import doh
    doh.serve("203.0.113.10",8443,"/tmp/dns-server.pem","/tmp/dns-server.key")
