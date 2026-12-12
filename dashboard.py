from datetime import date
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import pandas as pd
import streamlit as st
from storage import ThreatStorage
from collector import ThreatCollector
from analyzer import ThreatAnalyzer
st.set_page_config(page_title='Hotanalys Dashboard',page_icon='🛡️',layout='wide')
storage=ThreatStorage()
st.sidebar.title('Kontrollpanel')
if st.sidebar.button('Synkronisera / Hämta nya hot'):
    with st.spinner('Hämtar hot...'):
        collector=ThreatCollector(); entries=collector.fetch_all(); added=duplicates=failed=0
        for entry in entries:
            try:
                if storage.insert_entry(**entry): added+=1
                else: duplicates+=1
            except Exception:
                failed+=1
        st.sidebar.info(f'Nya: {added} | Dubbletter: {duplicates} | Lagringsfel: {failed}')
        if collector.errors: st.sidebar.warning('Källfel: '+', '.join(collector.errors))
view=st.sidebar.radio('Vy',['Dashboard & Hotanalys','IT-Forensik & Loggar'])
if view=='IT-Forensik & Loggar':
    st.title('IT-Forensik & Loggar')
    files=sorted((Path(__file__).parent/'logs').glob('*.log*'),reverse=True)
    if files:
        path=st.selectbox('Loggfil',files,format_func=lambda p:p.name)
        st.button('Uppdatera loggar')
        st.text_area('Senaste 200 raderna',''.join(path.read_text(encoding='utf-8',errors='replace').splitlines(keepends=True)[-200:]),height=500)
    else: st.info('Inga loggar')
    st.stop()
st.title('Automatiserad Hotanalys')
df=storage.get_all_entries()
if df.empty:
    st.info('Synkronisera för att hämta hot.'); st.stop()
with st.sidebar.form('filters'):
    source=st.selectbox('Källa',['Alla källor']+storage.get_unique_sources())
    keyword=st.text_input('Sök i titel, innehåll, sammanfattning eller CVE')
    category=st.selectbox('Kategori',['Alla kategorier','Ej analyserat','Ransomware','Sårbarhet & CVE','Skadlig kod','Nätfiske & Social Engineering','Övriga hot'])
    start=st.date_input('Från datum',date(2016,1,1))
    end=st.date_input('Till datum',date.today())
    unknown=st.checkbox('Inkludera okänt publiceringsdatum',True)
    limit=st.slider('Antal artiklar att analysera',1,300,20)
    st.form_submit_button('Kör filtrering')
if start>end: st.error('Från datum måste vara före till datum.'); st.stop()
filtered=df.copy()
if source!='Alla källor': filtered=filtered[filtered.source.eq(source)]
if keyword.strip():
    mask=pd.Series(False,index=filtered.index)
    for col in ['title','content','summary','cve_id']:
        mask |= filtered[col].fillna('').astype(str).str.contains(keyword.strip(),case=False,regex=False)
    filtered=filtered[mask]
if category!='Alla kategorier': filtered=filtered[filtered.category.eq(category)]
dates=pd.to_datetime(filtered.published,format='mixed',utc=True,errors='coerce').dt.date
mask=dates.between(start,end)
if unknown: mask |= dates.isna()
filtered=filtered[mask]
valid=filtered[filtered.analysis_status.eq('done')]
a,b,c=st.columns(3)
a.metric('Totalt antal poster',len(filtered)); b.metric('Genomsnittlig risk',f'{valid.risk_score.mean():.1f}/10' if not valid.empty else '—'); c.metric('Kritiska hot',int(valid.risk_score.ge(8).sum()))
mode=st.radio('Visa',['Alla','Kritiska','Ej analyserade / fel'],horizontal=True)
if mode=='Kritiska': displayed=valid[valid.risk_score.ge(8)]
elif mode=='Ej analyserade / fel': displayed=filtered[filtered.analysis_status.ne('done')]
else: displayed=filtered
redo=st.checkbox('Analysera även redan analyserade poster')
if st.button('Kör AI-analys på visade poster',type='primary'):
    pending=displayed if redo else displayed[displayed.analysis_status.ne('done')]
    rows=list(pending.head(limit).itertuples())
    if not rows: st.info('Inga poster att analysera.')
    elif not (os.getenv('GEMINI_API_KEY') or os.getenv('GOOGLE_API_KEY')): st.error('API-nyckel saknas i .env')
    else:
        progress=st.progress(0); ok=errors=0
        def run(row):
            return row.id,ThreatAnalyzer().analyze(row.title,row.content)
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures=[pool.submit(run,row) for row in rows]
            for i,future in enumerate(as_completed(futures),1):
                try:
                    row_id,result=future.result(); storage.update_analysis(row_id,**result)
                    if result['analysis_status']=='done': ok+=1
                    else: errors+=1
                except Exception: errors+=1
                progress.progress(i/len(rows))
        st.session_state['analysis_message']=f'Lyckade analyser: {ok}. Fel: {errors}.'
        st.rerun()
if 'analysis_message' in st.session_state: st.info(st.session_state.pop('analysis_message'))
st.subheader(f'Aktuella hot ({len(displayed)})')
page_size=50
page=st.number_input('Sida',1,max(1,(len(displayed)+page_size-1)//page_size),1)
for row in displayed.iloc[(page-1)*page_size:page*page_size].itertuples():
    risk=f'{int(row.risk_score)}/10' if row.analysis_status=='done' and pd.notna(row.risk_score) else 'Ej bedömd'
    with st.expander(f'[{risk}] {row.title} ({row.source})'):
        st.write('Kategori:',row.category); st.write('Publicerad:',row.published or 'Okänt'); st.write('Status:',row.analysis_status)
        st.write('Sammanfattning:',row.summary or row.content); st.write('Rekommendation:',row.recommendation or 'Ingen ännu')
        if row.link and row.link.startswith(('https://','http://')): st.link_button('Läs originalartikel',row.link)
