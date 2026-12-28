from .fetcher import retrieve, FetchError
from .analyze import report
def main():
    try:r=report(retrieve("https://example.com/"))
    except FetchError as exc:
        print("Live public example fetch unavailable:",exc.code)
        raise SystemExit(1) from None
    assert r["http"]["status"]==200 and r["seo"]["title"]
    print("Live public fetch:",r["http"]["status"],"title:",r["seo"]["title"],"observed timing:",r["performance"]["measurements"])
if __name__=="__main__":main()
