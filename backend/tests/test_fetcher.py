import ipaddress
from email.message import Message
import pytest
from oscore import fetcher
from oscore.fetcher import FetchError,normalize_url,public_ip,redacted,retrieve
@pytest.mark.parametrize("url",[
 "file:///etc/passwd","ftp://example.com","https://name:pass@example.com/","http://localhost/","http://127.0.0.1/","http://169.254.169.254/",
 "http://10.0.0.1/","http://192.168.1.1/","http://172.16.0.1/","http://100.64.0.1/","https://[::1]/","https://[::ffff:127.0.0.1]/",
 "https://[64:ff9b::7f00:1]/","http://0x7f000001/","http://2130706433/","http://127.1/","https://example.com:8443/",
 "https://metadata.google.internal/","https://example.com/reset/","https://example.com/?access_token=abc","https://example.com/abcdefghijklmnopqrstuvwxyz0123456789",
 "https://example.com\\\\@localhost","https://example.com/%40private","https://example.com:80","https://a.local/"
])
def test_reject(url):
    with pytest.raises(FetchError):normalize_url(url)
def test_redact_path_query():
    t=normalize_url("https://EXAMPLE.com/products/blue?color=red#frag")
    assert t.host=="example.com" and t.path_query=="/products/blue?color=red"
    assert redacted(t)=="https://example.com/[path-redacted]?[query-redacted]"
class Response:
    def __init__(self,status=200,headers=None,body=b"<title>Example</title>"):
        self.status=status;self.headers=Message();self.body=body;self.read_sizes=[]
        for k,v in (headers or {"Content-Type":"text/html"}).items():self.headers[k]=v
    def getheader(self,k):return self.headers.get(k)
    def getheaders(self):return list(self.headers.items())
    def read(self,n):self.read_sizes.append(n);return self.body[:n]
def mock_conn(responses,seen):
    class Conn:
        def __init__(self,target,ip,timeout):
            seen.append((target.host,str(ip),target.path_query));self.res=responses.pop(0)
        def request(self,method,path,headers):
            assert method=="GET" and headers["Accept-Encoding"]=="identity"
            assert "Authorization" not in headers and "Cookie" not in headers
        def getresponse(self):return self.res
        def close(self):pass
        def interrupt(self):pass
    return Conn
def test_each_redirect_validated_and_pinned():
    seen=[];calls=[]
    def dns(host,port,timeout):calls.append(host);return [ipaddress.ip_address("93.184.216.34")]
    r=retrieve("https://example.com",resolver=dns,connection_factory=mock_conn([Response(302,{"Location":"https://www.example.net/result?color=red"}),Response()],seen))
    assert calls==["example.com","www.example.net"] and seen[1]==("www.example.net","93.184.216.34","/result?color=red") and len(r.chain)==2
@pytest.mark.parametrize("loc",["http://127.0.0.1/","https://[::1]/","https://example.com:444/","http://169.254.169.254/","file:///etc/passwd"])
def test_redirect_private_rejected(loc):
    seen=[]
    with pytest.raises(FetchError):retrieve("https://example.com",resolver=lambda *_:["93.184.216.34"],connection_factory=mock_conn([Response(302,{"Location":loc})],seen))
    assert len(seen)==1
def test_mixed_dns_rebinding_rejected_before_socket():
    seen=[]
    with pytest.raises(FetchError):retrieve("https://example.com",resolver=lambda *_:["93.184.216.34","127.0.0.1"],connection_factory=mock_conn([],seen))
    assert not seen
def test_dns_answers_revalidated_after_same_host_redirect():
    seen=[];answers=iter([["93.184.216.34"],["127.0.0.1"]])
    with pytest.raises(FetchError):retrieve("https://example.com",resolver=lambda *_:next(answers),connection_factory=mock_conn([Response(302,{"Location":"/redirect"})],seen))
    assert len(seen)==1
def test_body_cap_and_mime():
    big=Response(body=b"x"*(fetcher.MAX_BODY+500))
    result=retrieve("https://example.com",resolver=lambda *_:["93.184.216.34"],connection_factory=mock_conn([big],[]))
    assert result.truncated and len(result.html)==fetcher.MAX_BODY and big.read_sizes==[fetcher.MAX_BODY+1]
    for headers in [{"Content-Type":"application/octet-stream"},{"Content-Type":"text/html","Content-Encoding":"gzip"}]:
        response=Response(headers=headers);result=retrieve("https://example.com",resolver=lambda *_:["93.184.216.34"],connection_factory=mock_conn([response],[]))
        assert result.html is None and not response.read_sizes
def test_socket_connects_numeric_and_tls_hostname(monkeypatch):
    events=[]
    class Sock:
        def settimeout(self,t):events.append(("timeout",t))
        def connect(self,address):events.append(("connect",address))
        def close(self):pass
        def shutdown(self,how):pass
    sock=Sock()
    class TLS:
        def wrap_socket(self,raw,server_hostname):assert raw is sock;events.append(("hostname",server_hostname));return sock
    monkeypatch.setattr(fetcher.socket,"socket",lambda family,kind:sock)
    monkeypatch.setattr(fetcher.ssl,"create_default_context",lambda:TLS())
    conn=fetcher.PinnedConnection(normalize_url("https://example.com"),public_ip("93.184.216.34"),1);conn.connect()
    assert ("connect",("93.184.216.34",443)) in events and ("hostname","example.com") in events
