from oscore.fetcher import Fetched,normalize_url,redacted
HTML="""<!doctype html><html><head><title>Fixture product</title>
<meta name="description" content="Synthetic test fixture"><meta property="og:title" content="Fixture"><meta property="og:description" content="Test">
<link rel="canonical" href="https://example.com/item"><script type="application/ld+json">{"@type":"Product","name":"Fixture","brand":{"name":"Example"},"sku":"TEST-01","offers":{"price":"19","priceCurrency":"INR","availability":"https://schema.org/InStock"}}</script></head>
<body><h1>Fixture product</h1><img src="/x.png" alt=""><a href="/details">Details</a><a href="https://example.org/">External</a></body></html>"""
def fake_fetch(raw):
    t=normalize_url(raw)
    return Fetched(t,200,{"content-type":"text/html","strict-transport-security":"max-age=100","content-security-policy":"default-src 'self'","x-content-type-options":"nosniff"},HTML,False,[{"source":redacted(t),"status":200}],{"dns_ms":1,"final_response_headers_ms":2,"elapsed_ms":3,"body_bytes_read":len(HTML)},"synthetic_fixture")
