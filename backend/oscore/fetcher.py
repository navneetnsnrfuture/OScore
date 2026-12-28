"""Bounded direct retrieval of public HTML. No proxy, browser, or credentials."""
from __future__ import annotations
import http.client, ipaddress, re, socket, ssl, threading, time
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from dataclasses import dataclass
from urllib.parse import urlsplit,urlunsplit,urljoin,parse_qsl,unquote
MAX_BODY=512*1024
MAX_REDIRECTS=4
MAX_TOTAL_SECONDS=12
DNS_POOL=ThreadPoolExecutor(max_workers=2,thread_name_prefix="public-dns")
DNS_SLOTS=threading.BoundedSemaphore(2)
DENY_SUFFIXES=(".local",".internal",".localhost",".onion",".lan",".home",".test",".invalid",".example")
SENSITIVE_KEY=re.compile(r"token|key|secret|password|auth|session|signature|credential|code|otp",re.I)
SENSITIVE_PATH=re.compile(r"@|(?:[a-zA-Z0-9_-]{32,})|(?:token|secret|session|password|auth|reset|magic[-_]?link)(?:[/=]|$)",re.I)
SAFE_HOST=re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
class FetchError(Exception):
    def __init__(self,code:str):
        super().__init__(code); self.code=code
@dataclass(frozen=True)
class Target:
    url:str
    host:str
    port:int
    scheme:str
    path_query:str
def public_ip(value:str):
    if "%" in value: raise FetchError("non_public_ip")
    try: ip=ipaddress.ip_address(value)
    except ValueError: raise FetchError("invalid_ip") from None
    if isinstance(ip,ipaddress.IPv6Address):
        if ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96") or ip in ipaddress.ip_network("64:ff9b:1::/48"):
            raise FetchError("non_public_ip")
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_private:
        raise FetchError("non_public_ip")
    return ip
def normalize_url(raw:str)->Target:
    if not isinstance(raw,str) or not raw or len(raw)>2048 or any(ord(c)<=32 or ord(c)==127 or c=="\\" for c in raw):
        raise FetchError("invalid_url")
    try:
        u=urlsplit(raw);scheme=u.scheme.lower()
        if scheme not in {"http","https"} or not u.netloc or u.username is not None or u.password is not None: raise FetchError("invalid_url")
        if not u.hostname or "%" in u.hostname: raise FetchError("invalid_host")
        host=u.hostname.rstrip(".").encode("idna").decode("ascii").lower();port=u.port or (443 if scheme=="https" else 80)
    except (ValueError,UnicodeError):raise FetchError("invalid_url") from None
    if port!=(443 if scheme=="https" else 80):raise FetchError("port_not_allowed")
    try:ipaddress.ip_address(host)
    except ValueError:
        if not SAFE_HOST.fullmatch(host) or len(host)>253 or "." not in host or host.endswith(DENY_SUFFIXES) or host in {"localhost.localdomain","metadata.google.internal"}:raise FetchError("non_public_host")
        if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+))*",host):raise FetchError("non_public_host")
        if any(not part or len(part)>63 or part.startswith("-") or part.endswith("-") for part in host.split(".")):raise FetchError("invalid_host")
    else:public_ip(host)
    try:
        if SENSITIVE_PATH.search(unquote(u.path)) or any(SENSITIVE_KEY.search(k) for k,_ in parse_qsl(u.query,max_num_fields=40)):raise FetchError("sensitive_url")
    except ValueError:raise FetchError("invalid_url") from None
    path=u.path or "/"
    if not path.isascii() or not u.query.isascii():raise FetchError("encode_url_first")
    authority=f"[{host}]" if ":" in host else host
    return Target(urlunsplit((scheme,authority,path,u.query,"")),host,port,scheme,path+("?"+u.query if u.query else ""))
def redacted(target:Target)->str:
    u=urlsplit(target.url)
    return f"{u.scheme}://{u.netloc}"+("/" if u.path=="/" else "/[path-redacted]")+("?[query-redacted]" if u.query else "")
def resolve_public(host,port,timeout):
    try:ipaddress.ip_address(host)
    except ValueError:pass
    else:return [public_ip(host)]
    if not DNS_SLOTS.acquire(blocking=False):raise FetchError("dns_busy")
    def lookup():
        try:return socket.getaddrinfo(host,port,type=socket.SOCK_STREAM,proto=socket.IPPROTO_TCP)
        finally:DNS_SLOTS.release()
    future=DNS_POOL.submit(lookup)
    try:rows=future.result(timeout=max(.05,min(timeout,3)))
    except TimeoutError:raise FetchError("dns_timeout") from None
    except OSError:raise FetchError("dns_failed") from None
    if not rows or len(rows)>32:raise FetchError("dns_failed")
    # Reject the entire answer if any address is unsafe.
    return list(dict.fromkeys(public_ip(row[4][0]) for row in rows))
class PinnedConnection(http.client.HTTPConnection):
    def __init__(self,target,ip,timeout):
        super().__init__(target.host,target.port,timeout=timeout);self.target=target;self.ip=public_ip(str(ip));self.active_socket=None
    def connect(self):
        family=socket.AF_INET6 if self.ip.version==6 else socket.AF_INET
        raw=socket.socket(family,socket.SOCK_STREAM);self.active_socket=raw;raw.settimeout(self.timeout)
        try:
            raw.connect((str(self.ip),self.port,0,0) if family==socket.AF_INET6 else (str(self.ip),self.port));self.sock=raw
            if self.target.scheme=="https":
                self.sock=ssl.create_default_context().wrap_socket(raw,server_hostname=self.target.host);self.active_socket=self.sock
        except BaseException:raw.close();raise
    def interrupt(self):
        s=self.active_socket
        if s:
            try:s.shutdown(socket.SHUT_RDWR)
            except OSError:pass
            try:s.close()
            except OSError:pass
@dataclass
class Fetched:
    final:Target
    status:int
    headers:dict[str,str]
    html:str|None
    truncated:bool
    chain:list[dict]
    timing:dict
    note:str|None
SAFE_HEADERS={"content-type","content-length","content-encoding","strict-transport-security","content-security-policy","x-content-type-options","referrer-policy","x-robots-tag","cache-control"}
def retrieve(raw:str,*,resolver=resolve_public,connection_factory=PinnedConnection)->Fetched:
    target=normalize_url(raw);start=time.monotonic();deadline=start+MAX_TOTAL_SECONDS;chain=[];total_dns=0.
    for hop in range(MAX_REDIRECTS+1):
        remain=deadline-time.monotonic()
        if remain<=0:raise FetchError("time_limit")
        dns_start=time.monotonic();ips=[public_ip(str(i)) for i in resolver(target.host,target.port,remain)]
        if not ips:raise FetchError("dns_failed")
        total_dns+=(time.monotonic()-dns_start)*1000;remain=deadline-time.monotonic()
        if remain<=0:raise FetchError("time_limit")
        conn=connection_factory(target,ips[0],min(4.,remain));timer=threading.Timer(remain,conn.interrupt);timer.daemon=True;timer.start()
        try:
            req_start=time.monotonic();conn.request("GET",target.path_query,headers={"User-Agent":"OScore/0.1 (public URL audit; no credentials)","Accept":"text/html, application/xhtml+xml;q=0.8","Accept-Encoding":"identity","Connection":"close"})
            response=conn.getresponse();header_ms=(time.monotonic()-req_start)*1000;chain.append({"source":redacted(target),"status":response.status})
            if response.status in {301,302,303,307,308}:
                loc=response.getheader("Location")
                if not loc or hop==MAX_REDIRECTS:raise FetchError("redirect_limit")
                target=normalize_url(urljoin(target.url,loc));continue
            headers={k.lower():v[:2048] for k,v in response.getheaders() if k.lower() in SAFE_HEADERS}
            media=headers.get("content-type","").split(";")[0].strip().lower();encoding=headers.get("content-encoding","identity").strip().lower()
            note=None;truncated=False;html=None;n=0
            if media not in {"text/html","application/xhtml+xml"}:note="non_html_body_not_downloaded"
            elif encoding not in {"","identity"}:note="compressed_body_not_downloaded"
            elif not (200<=response.status<300):note="unsuccessful_http_body_not_downloaded"
            else:
                content=response.read(MAX_BODY+1);n=len(content);truncated=n>MAX_BODY;content=content[:MAX_BODY]
                try:html=content.decode(response.headers.get_content_charset("utf-8"),errors="replace")
                except (LookupError,TypeError):html=content.decode("utf-8",errors="replace")
                if truncated:note="html_byte_limit"
            if time.monotonic()>deadline:raise FetchError("time_limit")
            return Fetched(target,response.status,headers,html,truncated,chain,{"dns_ms":round(total_dns,1),"final_response_headers_ms":round(header_ms,1),"elapsed_ms":round((time.monotonic()-start)*1000,1),"body_bytes_read":min(n,MAX_BODY+1)},note)
        except FetchError:raise
        except (ssl.SSLError,socket.timeout,OSError,http.client.HTTPException):raise FetchError("http_or_tls_failed") from None
        finally:timer.cancel();conn.close();conn.interrupt()
    raise FetchError("redirect_limit")
