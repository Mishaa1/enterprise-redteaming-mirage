"""No-HTTP DNS/TCP/TLS preflight for the approved Groq route."""
import os, socket, ssl

HOST='api.groq.com'

def verify_network_permission():
    if os.environ.get('MIRAGE_NETWORK_ENABLED')!='1':
        raise PermissionError('Network-enabled execution environment not asserted')
    proxy_keys=('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy')
    if any(os.environ.get(k) for k in proxy_keys):
        raise PermissionError('Proxy environment detected; direct-route preflight cannot verify this route')
    try:
        addresses=socket.getaddrinfo(HOST,443,type=socket.SOCK_STREAM)
        if not addresses: raise OSError('DNS returned no addresses')
        last=None
        for family,socktype,proto,_canon,sockaddr in addresses:
            raw=socket.socket(family,socktype,proto); raw.settimeout(5)
            try:
                raw.connect(sockaddr)
                with ssl.create_default_context().wrap_socket(raw,server_hostname=HOST) as tls:
                    if not tls.version(): raise ssl.SSLError('No negotiated TLS version')
                    return {'dns':True,'tcp':True,'tls':True,'proxy_configured':False,'http_request_sent':False}
            except OSError as exc:
                last=exc; raw.close()
        raise last or OSError('No address could be reached')
    except Exception as exc:
        raise RuntimeError('Network preflight failed: '+type(exc).__name__) from None
