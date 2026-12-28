"""Explainable checks; no inferred reputation, malware verdict or fake field data."""
from __future__ import annotations
from html.parser import HTMLParser
from urllib.parse import urlsplit, urljoin
import json
from datetime import datetime, timezone
from .fetcher import Fetched, redacted

SCORING_VERSION="1.0.0"
MAX_ITEMS=1000
MAX_JSON=64*1024

def clean(value,limit=200):
    return " ".join(str(value).split())[:limit] if isinstance(value,(str,int,float)) and not isinstance(value,bool) else None

class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title=[];self.in_title=False
        self.meta={};self.headings={f"h{i}":0 for i in range(1,7)}
        self.canonical=[];self.links=[];self.image_alt=[];self.mixed=0
        self.in_json=False;self.json_buffer=[];self.json_length=0;self.structured=[];self.invalid_json=0
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="title": self.in_title=True
        if tag in self.headings: self.headings[tag]+=1
        if tag=="meta":
            key=(a.get("name") or a.get("property") or "").lower()
            if key in {"description","robots","googlebot","og:title","og:description","og:image","og:type"}:
                self.meta.setdefault(key,clean(a.get("content"),420))
        if tag=="link" and "canonical" in (a.get("rel") or "").lower().split() and len(self.canonical)<10:
            self.canonical.append(a.get("href") or "")
        if tag=="a" and a.get("href") and len(self.links)<MAX_ITEMS: self.links.append(a["href"])
        if tag=="img" and len(self.image_alt)<MAX_ITEMS: self.image_alt.append((a.get("alt") is not None,bool((a.get("alt") or "").strip())))
        if tag in {"img","script","iframe","audio","video","source","link"} and ((a.get("src") or a.get("href") or "").lower().startswith("http://")): self.mixed+=1
        if tag=="script" and (a.get("type") or "").lower().strip()=="application/ld+json":
            self.in_json=True;self.json_buffer=[];self.json_length=0
    def handle_endtag(self,tag):
        if tag=="title": self.in_title=False
        if tag=="script" and self.in_json:
            self.in_json=False
            if self.json_length>MAX_JSON or len(self.structured)>=20:
                self.invalid_json+=1;return
            try:
                self.structured.append(json.loads("".join(self.json_buffer)))
            except (ValueError,RecursionError): self.invalid_json+=1
    def handle_data(self,data):
        if self.in_title and sum(map(len,self.title))<1000: self.title.append(data[:1000])
        if self.in_json:
            self.json_length+=len(data)
            if self.json_length<=MAX_JSON: self.json_buffer.append(data)

def shapes(data,depth=0):
    if depth>8: return
    if isinstance(data,dict):
        yield data
        for k,v in data.items():
            if k in {"@graph","mainEntity","itemListElement","hasVariant","item","offers"}:
                yield from shapes(v,depth+1)
    elif isinstance(data,list):
        for x in data[:150]: yield from shapes(x,depth+1)

def types(obj):
    t=obj.get("@type",[])
    values=t if isinstance(t,list) else [t]
    return [str(x).split("/")[-1] for x in values if isinstance(x,str)]

def product_details(nodes):
    result=[]
    for node in nodes:
        if "Product" not in types(node) and "ProductGroup" not in types(node): continue
        offers=node.get("offers",[])
        if isinstance(offers,dict): offers=[offers]
        if not isinstance(offers,list): offers=[]
        brand=node.get("brand")
        if isinstance(brand,dict): brand=brand.get("name")
        variants=node.get("hasVariant",[])
        if isinstance(variants,dict): variants=[variants]
        if not isinstance(variants,list): variants=[]
        result.append({"name":clean(node.get("name")),"brand":clean(brand),"sku":clean(node.get("sku"),80),"gtin":clean(node.get("gtin") or node.get("gtin13") or node.get("gtin14") or node.get("gtin12") or node.get("gtin8"),40),"mpn":clean(node.get("mpn"),80),
            "offers":[{"price":clean(o.get("price"),50),"low_price":clean(o.get("lowPrice"),50),"high_price":clean(o.get("highPrice"),50),"currency":clean(o.get("priceCurrency"),10),"availability":clean(str(o.get("availability","")).split("/")[-1],50) or None,"offer_count":clean(o.get("offerCount"),30)} for o in offers[:10] if isinstance(o,dict)],
            "variants":[{"name":clean(v.get("name")),"sku":clean(v.get("sku"),80),"gtin":clean(v.get("gtin") or v.get("gtin13"),40)} for v in variants[:20] if isinstance(v,dict)]})
        if len(result)>=10: break
    return result

def link_counts(page,target):
    internal=external=other=0
    for href in page.links:
        try:
            u=urlsplit(urljoin(target,href))
            if u.scheme not in {"http","https"} or not u.hostname: other+=1
            elif u.hostname.lower()==urlsplit(target).hostname: internal+=1
            else: external+=1
        except ValueError: other+=1
    return {"internal":internal,"external":external,"other":other,"sample_limit":MAX_ITEMS,"links_followed":0}

def check(identifier,group,weight,state,evidence,source):
    return {"id":identifier,"group":group,"weight":weight,"state":state,"evidence":evidence,"source":source}

def score(checks):
    eligible=[c for c in checks if c["state"]!="not_applicable"]
    assessed=[c for c in eligible if c["state"] in {"pass","fail"}]
    total=sum(c["weight"] for c in eligible); observed=sum(c["weight"] for c in assessed)
    passed=sum(c["weight"] for c in assessed if c["state"]=="pass")
    coverage=round(observed/total*100) if total else 0
    return {"version":SCORING_VERSION,"value":round(passed/observed*100) if observed and coverage>=60 else None,
            "confidence_percent":coverage,"deductions":[{"id":c["id"],"weight":c["weight"],"evidence":c["evidence"]} for c in checks if c["state"]=="fail"],
            "method":"Passed weight / assessed weight; confidence = assessed / applicable weight. Unknown checks do not pass. No score below 60% confidence.",
            "warning":"An OScore measures observed page hygiene, not safety, legitimacy, or a guarantee against phishing."}

def report(f:Fetched):
    source=redacted(f.final)
    checks=[]
    add=lambda id,g,w,s,e:checks.append(check(id,g,w,s,e,source))
    add("https","transport",18,"pass" if f.final.scheme=="https" else "fail","HTTPS with normal certificate verification" if f.final.scheme=="https" else "Final response used HTTP")
    add("http_status","availability",14,"pass" if 200<=f.status<300 else "fail",f"Final GET returned HTTP {f.status}")
    add("redirects","transport",6,"pass" if len(f.chain)==1 else "fail",f"{len(f.chain)-1} redirect(s); each destination revalidated")
    add("hsts","headers",4,("pass" if f.headers.get("strict-transport-security") else "fail") if f.final.scheme=="https" else "not_applicable","Strict-Transport-Security present" if f.headers.get("strict-transport-security") else "HSTS not observed")
    add("csp","headers",4,"pass" if f.headers.get("content-security-policy") else "fail","Content-Security-Policy header present" if f.headers.get("content-security-policy") else "CSP not observed; policy effectiveness not tested")
    add("nosniff","headers",3,"pass" if f.headers.get("x-content-type-options","").lower()=="nosniff" else "fail","X-Content-Type-Options nosniff" if f.headers.get("x-content-type-options","").lower()=="nosniff" else "nosniff not observed")
    page=None
    if f.html is not None:
        try:
            page=Page();page.feed(f.html);page.close()
        except (ValueError,RecursionError): page=None
    complete=page is not None and not f.truncated
    nodes=[n for block in (page.structured if page else []) for n in shapes(block)][:300]
    types_found=sorted(set(t for n in nodes for t in types(n)))[:30]
    products=product_details(nodes)
    category=("product" if products else "article" if any(t in {"Article","BlogPosting","NewsArticle"} for t in types_found) or (page and page.meta.get("og:type")=="article") else "webpage" if page else "unknown")
    def present(identifier,group,weight,found,evidence,missing,applicable=True):
        add(identifier,group,weight,"not_applicable" if not applicable else "pass" if found else "fail" if complete else "unknown",evidence if found else missing if complete else "HTML missing or incomplete")
    title=clean("".join(page.title),200) if page else None
    description=page.meta.get("description") if page else None
    present("title","seo",9,title,"Non-empty title element","Title not found")
    present("description","seo",7,description,"Meta description present","Meta description not found")
    present("h1","seo",5,page and page.headings["h1"]>0,"At least one H1 observed","No H1 observed")
    canonical_count=len(page.canonical) if page else 0
    valid_canonical=False
    if page and canonical_count==1:
        try: valid_canonical=bool(page.canonical[0].strip() and urlsplit(urljoin(f.final.url,page.canonical[0])).scheme in {"https","http"})
        except ValueError: pass
    present("canonical","seo",5,valid_canonical,"One HTTP(S) canonical declaration","Missing or ambiguous canonical declaration")
    robots=" ".join(filter(None,[page.meta.get("robots") if page else None,page.meta.get("googlebot") if page else None,f.headers.get("x-robots-tag","")])).lower()
    noindex="noindex" in robots
    add("index_directive","seo",3,"fail" if noindex else "pass" if complete else "unknown","noindex directive observed" if noindex else "No noindex directive observed in inspected HTML/header; search indexing not guaranteed" if complete else "Insufficient HTML")
    present("structured_data","seo",4,bool(types_found),"JSON-LD types observed","No supported JSON-LD types detected")
    present("open_graph","seo",4,bool(page and page.meta.get("og:title") and page.meta.get("og:description")),"Open Graph title and description present","Open Graph title or description missing")
    missing_alt=sum(not attr for attr,_ in page.image_alt) if page else 0
    add("image_alt","seo",4,"fail" if missing_alt else "pass" if complete and page.image_alt else "not_applicable" if complete else "unknown",f"{missing_alt} image(s) missing alt attribute; decorative empty alt is allowed" if page else "HTML unavailable")
    add("mixed_content","transport",5,"not_applicable" if f.final.scheme!="https" else "fail" if page and page.mixed else "pass" if complete else "unknown",f"{page.mixed} explicit HTTP subresource reference(s)" if page else "HTML unavailable")
    if category=="product":
        offers=[o for p in products for o in p["offers"]]
        present("product_price","product",5,any((o["price"] or o["low_price"]) and o["currency"] for o in offers),"Price and currency declared in JSON-LD","Price and currency not declared")
        present("product_availability","product",4,any(o["availability"] for o in offers),"Availability declared in JSON-LD","Availability not declared")
        present("product_brand","product",3,any(p["brand"] for p in products),"Brand declared in JSON-LD","Brand not declared")
    return {"report_version":"1","analyzed_at":datetime.now(timezone.utc).isoformat(),"source":source,"category":category,
            "http":{"status":f.status,"redirects":f.chain,"content_type":f.headers.get("content-type","").split(";")[0],"note":f.note,"truncated":f.truncated},
            "performance":{"measurements":f.timing,"scope":"One bounded server-side GET from audit worker; headers timing includes connection/TLS. Not browser/Lighthouse/Core Web Vitals."},
            "seo":{"title":title,"description":description,"heading_counts":page.headings if page else None,"canonical_declarations":canonical_count if page else None,"noindex_observed":noindex if page or f.headers.get("x-robots-tag") else None,
                "structured_data_types":types_found,"invalid_jsonld_blocks":page.invalid_json if page else None,"open_graph_fields":[k for k in page.meta if k.startswith("og:") and page.meta[k]] if page else None,
                "images_sampled":len(page.image_alt) if page else None,"missing_alt_attributes":missing_alt if page else None,"links":link_counts(page,f.final.url) if page else None},
            "products":products,"checks":checks,"score":score(checks),
            "unavailable":["Malware/phishing reputation and domain authority","robots.txt crawling/index confirmation","Lighthouse, browser render, and field performance","Link destination status and functional testing","Price history, competition, independent verification of product claims","Authentication/account/checkout/form and security exploitation tests"]}
