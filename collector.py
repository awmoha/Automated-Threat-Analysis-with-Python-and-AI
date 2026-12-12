from datetime import datetime, timezone, timedelta
import feedparser
import requests
from bs4 import BeautifulSoup
from logger_setup import setup_logger
logger = setup_logger('collector')
FEEDS={'The Hacker News':'https://thehackernews.com/feeds/posts/default','BleepingComputer':'https://www.bleepingcomputer.com/feed/'}
class ThreatCollector:
    def __init__(self,rss_feeds=None):
        self.rss_feeds=FEEDS if rss_feeds is None else rss_feeds
        self.errors=[]
    def fetch_all(self):
        self.errors=[]
        entries=[]
        for name, fn in [(n,lambda u=u,n=n:self.rss(n,u)) for n,u in self.rss_feeds.items()]+[('CISA KEV',self.kev),('NIST NVD',self.nvd)]:
            try:
                rows=fn(); entries.extend(rows); logger.info('%s: %s entries',name,len(rows))
            except Exception as e:
                self.errors.append(name); logger.error('%s: %s',name,e)
        return entries
    def get(self,url,**kwargs):
        r=requests.get(url,timeout=25,headers={'User-Agent':'ThreatIntelPipeline/1.0'},**kwargs); r.raise_for_status(); return r
    def entry(self,title,content,link,source,published,cve_id=None):
        return dict(title=title,content=BeautifulSoup(content or '', 'html.parser').get_text(' ',strip=True),link=link,source=source,published=published,fetched_at=datetime.now(timezone.utc).isoformat(),cve_id=cve_id)
    def rss(self,name,url):
        p=feedparser.parse(self.get(url).content)
        if p.bozo and not p.entries: raise ValueError('Invalid RSS feed')
        return [self.entry(e.get('title','Ingen titel'),e.get('summary',e.get('description','')),e.get('link',''),name,e.get('published') or e.get('updated')) for e in p.entries]
    def kev(self):
        data=self.get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json').json()
        return [self.entry(f"[{i['cveID']}] {i.get('vulnerabilityName','')}",f"Aktivt utnyttjad sårbarhet. {i.get('shortDescription','')} Åtgärd: {i.get('requiredAction','')}",f"https://www.cisa.gov/known-exploited-vulnerabilities?search_api_fulltext={i['cveID']}",'CISA KEV',i.get('dateAdded'),i['cveID']) for i in data['vulnerabilities']]
    def nvd(self):
        end=datetime.now(timezone.utc); start=end-timedelta(days=7)
        params={'pubStartDate':start.isoformat(timespec='milliseconds'),'pubEndDate':end.isoformat(timespec='milliseconds'),'resultsPerPage':2000}
        rows=[]; index=0
        while True:
            data=self.get('https://services.nvd.nist.gov/rest/json/cves/2.0',params={**params,'startIndex':index}).json()
            batch=data['vulnerabilities']
            for item in batch:
                c=item['cve']; cid=c['id']; desc=next((d['value'] for d in c.get('descriptions',[]) if d.get('lang')=='en'),'')
                rows.append(self.entry(f'[{cid}] Sårbarhet (NIST NVD)',desc,f'https://nvd.nist.gov/vuln/detail/{cid}','NIST NVD',c.get('published'),cid))
            index+=len(batch)
            if not batch or index>=data['totalResults']: break
            import time; time.sleep(6)
        return sorted(rows,key=lambda r:r['published'] or '',reverse=True)
