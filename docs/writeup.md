Automatiserad hotanalys 
En OSINT och AI-baserad 
prototyp för automatiserad hotanalys

Group 7

Abdulateft Tillo, Kamal Alhariri, 
Mohammad Awad, 
Laris Lelis 

Projektets Github
GitHub – Automated Threat Analysis with Python and AI



Sammanfattning
I detta projekt utvecklade vi en Python-baserad prototyp för automatiserad insamling, bearbetning och analys av cybersäkerhetshot från öppna källor. Systemet kombinerar RSS-flöden, API-baserad datainsamling, SQLite och Google Gemini för att klassificera hot samt generera riskpoäng, sammanfattningar och förebyggande säkerhetsrekommendationer. Resultaten visualiseras i ett användargränssnitt utvecklat med Streamlit.
Resultaten visar att AI-baserad analys effektiviserade bearbetningen av hotinformation och minskade behovet av manuellt arbete. Vid den manuella granskningen uppvisade AI-modellen god träffsäkerhet, vilket stärktes av överensstämmelsen mellan modellens riskbedömningar och tillgängliga CVSS-poäng. Genom parallell bearbetning och optimering av AI-modellens parametrar förbättrade vi även systemets bearbetningshastighet.
Projektet visar att kombinationen av OSINT och AI har god potential att fungera som ett effektivt beslutsstöd inom Cyber Threat Intelligence (CTI). Vi identifierade samtidigt begränsningar avseende datakvalitet, AI-modellens tillförlitlighet, externa tjänster och forensisk spårbarhet. En mer omfattande kvantitativ utvärdering skulle ytterligare kunna stärka slutsatserna om systemets effektivitet och träffsäkerhet.

Nyckelord: CTI, OSINT, AI, RSS, REST API, CVE, CVSS, IT-forensik.

1. Inledning	4
1.1 Bakgrund	4
1.2 Problemformulering	4
1.3 Syfte	4
1.4 Frågeställning	4
1.5 Avgränsningar	5
2. Teoretisk bakgrund och tidigare forskning	6
2.1 Cyber Threat Intelligence (CTI)	6
2.2 Open Source Intelligence (OSINT)	6
2.3 RSS och API-baserad datainsamling	6
2.4 AI och stora språkmodeller	6
2.5 CVE, CVSS och riskbedömning	7
2.6 Tidigare forskning	7
3. Metod och praktiskt genomförande	8
3.1 Metodval	8
3.2 Datakällor och insamlingsstrategi	8
3.3 Systemarkitektur	8
3.4 Datainsamling och datalagring	9
3.5 AI-baserad hotanalys	9
3.6 Filtrering och visualisering	10
3.7 Prestandaoptimering	10
3.8 Testning och verifiering	10
4. Resultat	12
4.1 Den utvecklade prototypen	12
4.2 Datainsamling och filtrering	12
4.3 AI-baserad klassificering och riskbedömning	12
5. Diskussion	13
5.1 Resultatdiskussion	13
5.2 Metodens styrkor och svagheter	13
5.3 Jämförelse med tidigare forskning	13
5.4 IT-forensiskt perspektiv	13
5.5 Etiska och juridiska aspekter	14
5.6 Tillförlitlighet och begränsningar	14
6. Slutsats	15
7. Framtida arbete	15
Referenser	16
1. Inledning
1.1 Bakgrund
Information om cybersäkerhetshot, sårbarheter och cyberangrepp publiceras kontinuerligt genom säkerhetsbloggar, myndigheter och sårbarhetsdatabaser. Den omfattande mängden information gör det tidskrävande att manuellt samla in, analysera och prioritera relevanta hot. Cyber Threat Intelligence (CTI) spelar därför en viktig roll i arbetet med att identifiera och förstå befintliga och framväxande hot samt stödja säkerhetsrelaterat beslutsfattande (Tounsi & Rais, 2018).
Utvecklingen inom artificiell intelligens (AI) och Natural Language Processing (NLP) har skapat nya möjligheter att automatisera bearbetningen och analysen av stora mängder ostrukturerad text. Genom att kombinera dessa tekniker med Open Source Intelligence (OSINT) kan insamling, klassificering och riskbedömning av cybersäkerhetshot effektiviseras (Ferrag m.fl., 2024).
Mot denna bakgrund valde vi att utveckla en Python-baserad prototyp som kombinerar automatiserad datainsamling från öppna källor med AI-baserad textanalys. Vår ambition var att minska behovet av manuellt arbete, effektivisera identifieringen av relevanta hot och skapa ett beslutsstöd för förebyggande cybersäkerhetsarbete.
1.2 Problemformulering
Hotinformation är utspridd över flera källor och presenteras i olika format. Sårbarhetsdatabaser erbjuder strukturerade uppgifter medan säkerhetsartiklar ofta kräver tolkning. Automatisering kan minska manuellt arbete, men generativ AI kan också producera felaktiga uppgifter och inkonsekventa bedömningar (Ji m.fl., 2023).
1.3 Syfte
Syftet med vårt projekt är att utveckla och undersöka en Python-baserad prototyp som kombinerar automatiserad datainsamling från öppna källor (OSINT) med AI-baserad textanalys för att effektivisera identifiering, klassificering och riskbedömning av cybersäkerhetshot.
Vi vill även undersöka hur AI kan bidra till att minska behovet av manuellt arbete, förbättra prioriteringen av hot och generera relevanta förebyggande säkerhetsrekommendationer. Vidare syftar projektet till att identifiera och diskutera tekniska, IT-forensiska, etiska och juridiska begränsningar som är förknippade med automatiserad hotanalys.
1.4 Frågeställning
Hur kan automatiserad datainsamling från öppna källor i kombination med AI-baserad textanalys användas för att identifiera, klassificera och riskbedöma cybersäkerhetshot samt generera förebyggande säkerhetsrekommendationer?
Hur kan RSS-flöden och API-baserad datainsamling integreras för att strukturera hotinformation?
Hur kan stora språkmodeller användas för klassificering, sammanfattning och riskbedömning?
Vilka tekniska och IT-forensiska begränsningar påverkar tillförlitligheten?
1.5 Avgränsningar
Projektet avgränsas till offentliga informationskällor: The Hacker News, BleepingComputer, CISA KEV och NIST NVD. Systemet utför inte aktiva penetrationstester eller exploatering. AI-bedömningar är vägledande beslutsstöd.

2. Teoretisk bakgrund och tidigare forskning
2.1 Cyber Threat Intelligence (CTI)
Cyber Threat Intelligence (CTI) innebär att hotrelaterad rådata samlas in, bearbetas och omvandlas till användbar kunskap som stödjer säkerhetsrelaterat beslutsfattande. CTI-processen omfattar vanligtvis sex faser: planering, insamling, bearbetning, analys, spridning och återkoppling (Tounsi & Rais, 2018).
I vårt projekt valde vi att fokusera på insamling, bearbetning, analys och presentation av hotinformation. Genom att automatisera dessa delar av CTI-processen ville vi effektivisera hanteringen av stora informationsmängder, minska behovet av manuellt arbete och underlätta identifiering och prioritering av relevanta cybersäkerhetshot.
2.2 Open Source Intelligence (OSINT)
OSINT innebär systematisk insamling och analys av offentligt tillgänglig information. Martins och Medeiros (2022) beskriver hur automatiserad klassificering och berikning kan förbättra hotinformationens kvalitet. RSS och API är tekniska insamlingsmekanismer inom projektets OSINT-arbete.
2.3 RSS och API-baserad datainsamling
RSS är ett standardiserat XML-format för uppdateringar från webbplatser. Ett API möjliggör informationsutbyte mellan system. HTTP GET används för att hämta information från NVD:s REST API och CISA:s JSON-flöde. Detta skiljer sig från web scraping, där information extraheras från webbsidors innehåll.
Egenskap
RSS
API/JSON-flöde
Format
XML
JSON
Information
Nyhetsrubriker och utdrag
Strukturerade sårbarhetsuppgifter
Källor
The Hacker News, BleepingComputer
NIST NVD, CISA KEV

2.4 AI och stora språkmodeller
Språkmodeller kan användas för klassificering, informationsutvinning och sammanfattning. Ferrag m.fl. (2024) undersöker språkmodeller inom cybersäkerhet, medan Ji m.fl. (2023) beskriver risker med hallucinationer. AI-resultat behöver därför verifieras mot källmaterialet.
2.5 CVE, CVSS och riskbedömning
CVE identifierar offentligt kända sårbarheter. CVSS är ett standardiserat mått på teknisk allvarlighetsgrad, inte ett fullständigt mått på verksamhetsrisk. AI-riskpoängen är en separat uppskattning.
CVSS (0–10)
AI-riskpoäng (1–10)
Standardiserad allvarlighetsgrad
Modellens vägledande uppskattning
Avser sårbarheter
Kan avse flera hotkategorier
Verifierbar extern källa
Genereras av Gemini

2.6 Tidigare forskning
Tidigare forskning har belyst möjligheterna att automatisera insamling, bearbetning och analys av cybersäkerhetshot. Borges Amaro m.fl. (2022) presenterar ett metodologiskt ramverk för insamling, bearbetning, analys och visualisering av CTI, vilket även implementeras genom en Python-baserad prototyp. Deras arbete är särskilt relevant för vårt projekt eftersom det behandlar flera av de centrala funktioner som vi har integrerat i vårt system.
Martins och Medeiros (2022) presenterar AECCP, en lösning för automatiserad klassificering, filtrering och berikning av hotinformation från öppna källor. Zhao m.fl. (2020) presenterar i sin tur TIMiner, ett system som använder maskininlärning för att automatiskt extrahera och klassificera information om cybersäkerhetshot. Sauerwein m.fl. (2017) undersöker plattformar för delning av hotinformation och belyser betydelsen av tekniska lösningar inom CTI.
Dessa studier utgjorde en vetenskaplig grund för utvecklingen av vår prototyp. Med utgångspunkt i tidigare forskning valde vi att kombinera automatiserad datainsamling, AI-baserad textanalys, riskbedömning och visualisering i ett gemensamt system. Vår lösning skiljer sig genom användningen av en stor språkmodell för att inte enbart klassificera hotinformation, utan även generera sammanfattningar, riskbedömningar och förebyggande säkerhetsrekommendationer.

3. Metod och praktiskt genomförande
3.1 Metodval
Vi genomförde projektet som ett iterativt utvecklingsarbete där systemets funktioner utvecklades, testades och förbättrades stegvis. Arbetet omfattade integration av externa datakällor, implementering av datalagring, AI-baserad hotanalys och utveckling av ett användargränssnitt för visualisering av hotinformation. Under utvecklingsprocessen genomförde vi funktionella tester för att identifiera tekniska problem, optimera systemets prestanda och säkerställa att de olika komponenterna fungerade tillsammans.
3.2 Datakällor och insamlingsstrategi
Källa
Metod
Information
The Hacker News
RSS
Säkerhetsnyheter
BleepingComputer
RSS
Incidenter och sårbarheter
CISA KEV
HTTP GET / JSON
Kända utnyttjade sårbarheter
NIST NVD
REST API
CVE och sårbarhetsdata

3.3 Systemarkitektur
Vi valde att utveckla systemet med en modulär arkitektur där datainsamling, datalagring, AI-baserad analys och presentation är uppdelade i separata komponenter. Denna struktur underlättar felsökning, underhåll och vidareutveckling av systemet. Den modulära arkitekturen gör det även möjligt att integrera ytterligare datakällor, byta AI-modell eller utveckla enskilda funktioner utan att behöva förändra hela systemet.
Komponent
Ansvar
collector.py
Insamling och normalisering
storage.py / SQLite
Lagring, dubbletthantering och uppdatering
analyzer.py / Gemini
AI-klassificering och riskbedömning
dashboard.py / Streamlit
Filtrering, analysstyrning och presentation
logger_setup.py
Systemloggning och felsökning
.env
Lokal konfiguration och API-nycklar


Figur 1. Förenklat informationsflöde
3.4 Datainsamling och datalagring
ThreatCollector hämtar och normaliserar rubriker, innehåll, källor, länkar och publiceringstider. ThreatStorage lagrar poster och analysresultat i SQLite. Dubbletthanteringen begränsar upprepade poster men kan inte alltid identifiera olika artiklar om samma hot.
3.5 AI-baserad hotanalys
ThreatAnalyzer kommunicerar med Gemini API via en strukturerad prompt. Modellen genererar kategori, hotnivå, riskpoäng, svensk sammanfattning och rekommendation. Kategorierna är ransomware, sårbarhet och CVE, skadlig kod, nätfiske och social engineering samt övriga hot. CVSS visas separat när ett verifierbart värde finns. Modellversionen behöver kontrolleras mot slutlig kod.
3.6 Filtrering och visualisering
Streamlit-gränssnittet erbjuder filtrering efter källa, kategori, datum och nyckelord samt vyer för analysstatus och kritiska poster. Nyckeltal omfattar antal poster, genomsnittlig AI-riskpoäng och antal kritiska poster. En separat loggvy stödjer felsökning.
3.7 Prestandaoptimering
För att effektivisera analysprocessen ersattes den ursprungliga sekventiella bearbetningen med parallell bearbetning genom Python-biblioteket ThreadPoolExecutor. Genom att använda tre arbetstrådar kunde vi analysera flera cybersäkerhetshot samtidigt och därmed minska väntetiden.
Vi begränsade även indatalängden till 1 000 tecken och antalet utdatatokens till 150 för att minska resursförbrukningen och effektivisera kommunikationen med Gemini API. Modellens temperatur sattes till 0,1 för att uppnå mer konsekventa och förutsägbara analysresultat.
Genom dessa optimeringar upplevde vi en tydlig förbättring av systemets effektivitet och bearbetningshastighet. Vi identifierade dock att systemets prestanda fortfarande påverkas av externa faktorer, såsom nätverksfördröjningar, API-kvoter och AI-tjänstens svarstider.
3.8 Testning och verifiering
För att utvärdera AI-modellens tillförlitlighet genomförde vi en manuell granskning av ett urval av genererade riskpoäng, hotkategorier och säkerhetsrekommendationer. Resultaten jämfördes med informationen i originalartiklarna samt tillgängliga CVSS-poäng. Vid granskningen observerade vi en god överensstämmelse mellan AI-modellens bedömningar och källinformationen, vilket indikerar att modellen har god förmåga att klassificera och riskbedöma cybersäkerhetshot. Granskningen var dock begränsad i omfattning, vilket innebär att en mer omfattande utvärdering skulle kunna stärka slutsatserna om modellens generella träffsäkerhet.

4. Resultat
4.1 Den utvecklade prototypen
Projektet resulterade i en prototyp som integrerar datainsamling, lokal lagring, AI-analys och visualisering. Användaren kan initiera synkronisering och analys via gränssnittet.
4.2 Datainsamling och filtrering
Information från olika källor kan presenteras i en gemensam datastruktur och filtreras efter bland annat källa, datum och kategori.
4.3 AI-baserad klassificering och riskbedömning
AI-genererade analysresultat presenteras tillsammans med källinformation, CVSS-poäng och länkar till originalkällorna. Vid granskningen av de analyserade sårbarheterna observerades en överensstämmelse mellan AI-modellens riskbedömningar och de tillgängliga CVSS-poängen. Detta indikerar att modellen kan bidra till en relevant klassificering och prioritering av cybersäkerhetshot. Resultatet bör dock betraktas som en indikation på modellens tillförlitlighet, eftersom någon omfattande kvantitativ utvärdering inte har genomförts.
5. Diskussion
5.1 Resultatdiskussion
Kombinationen av RSS och API möjliggör hantering av både nyhetsbaserad och strukturerad hotinformation. Resultaten visar att AI-baserad analys effektiviserade bearbetningen av hotinformation och minskade behovet av manuellt arbete. AI-modellen uppvisade även god träffsäkerhet i klassificeringen och riskbedömningen av de granskade hoten, vilket stärktes av överensstämmelsen mellan modellens bedömningar och tillgängliga CVSS-poäng. Detta indikerar att AI kan fungera som ett effektivt stöd vid automatiserad hotanalys och prioritering av cybersäkerhetshot.
5.2 Metodens styrkor och svagheter
Styrkor
Svagheter
Modulär arkitektur och flera källor
Externa beroenden och API-kvoter
Automatiserad klassificering
Hallucinationer och varierande bedömningar
Filtrering och lokal lagring
Semantiska dubbletter och begränsat textunderlag
Loggning och källänkar
Begränsad integritetssäkring och risk för prompt injection

5.3 Jämförelse med tidigare forskning
Projektet har likheter med CTI-ramverket hos Borges Amaro m.fl. (2022), OSINT-klassificeringen hos Martins och Medeiros (2022) och textanalysen hos Zhao m.fl. (2020). Det egna bidraget är främst praktisk integration av öppna källor, generativ AI, lokal lagring och svenska sammanfattningar, inte en ny AI-algoritm.
5.4 IT-forensiskt perspektiv
Systemet fungerar som kontextstöd vid incidentutredningar snarare än som primärt bevismaterial från komprometterade system. Publiceringstider kan bidra till tidslinjeanalys, men anger inte nödvändigtvis när en sårbarhet först blev känd. Dokumentation och integritet är centrala inom digital forensik (Kent m.fl., 2006; Sindhu m.fl., 2012).
Egenskap
Nuvarande stöd
Förbättring
Källidentifiering
Källnamn och länk
Bevara råmaterial
Tidsreferenser
Publicering och loggar
Separata UTC-tider
Integritet
Inte dokumenterad
SHA-256 och skyddad lagring
Chain of custody
Inte fullständig
Dokumenterad hanteringskedja
Reproducerbarhet
Begränsad
Prompt och modellversion

5.5 Etiska och juridiska aspekter
Insamling från öppna källor måste beakta användarvillkor, belastning, upphovsrätt och dataskydd. Offentlig information kan innehålla personuppgifter och omfattas av GDPR. Extern AI-överföring kräver därför kontroll av vilket material som skickas. API-nycklar ska lagras lokalt och undantas från Git. Rekommendationer bör verifieras innan säkerhetskritiska åtgärder genomförs.
5.6 Tillförlitlighet och begränsningar
Begränsad indatatext kan utelämna tekniska detaljer. Låg temperatur garanterar inte korrekta eller identiska svar. Externa texter kan även innehålla instruktioner som påverkar modellen genom indirekt prompt injection. Utan systematisk utvärdering kan precision, recall och generell klassificeringsförmåga inte fastställas.

6. Slutsats
Projektet visar hur automatiserad datainsamling från öppna källor kan kombineras med AI-baserad textanalys i en sammanhängande CTI-prototyp. Genom användning av RSS, API, SQLite och Gemini möjliggör systemet automatiserad insamling, strukturering, klassificering, riskbedömning och visualisering av hotinformation.
Resultaten visar att AI-baserad analys effektiviserade bearbetningen av hotinformation och minskade behovet av manuellt arbete. AI-modellen uppvisade god träffsäkerhet vid klassificering och riskbedömning av de granskade hoten, vilket stärktes av överensstämmelsen mellan modellens bedömningar och tillgängliga CVSS-poäng. Systemets användargränssnitt underlättar dessutom identifiering och prioritering av relevanta cybersäkerhetshot. Projektet visar att kombinationen av OSINT och AI har god potential att effektivisera och förbättra arbetet med Cyber Threat Intelligence (CTI). Trots de positiva resultaten behöver begränsningar avseende datakvalitet, AI-modellens tillförlitlighet, externa beroenden och forensisk integritet beaktas. En mer omfattande kvantitativ utvärdering skulle ytterligare kunna stärka slutsatserna om systemets effektivitet och träffsäkerhet.
7. Framtida arbete
Förbättring
Syfte
Verifierad CVSS-berikning
Tillförlitliga sårbarhetsuppgifter
Semantisk deduplicering
Minska överlappande hotposter
Kvantitativ AI-utvärdering
Mäta precision, recall och F1
Skydd mot prompt injection
Minska risken för manipulerad analys
Hashning och skyddad loggning
Stärka forensisk integritet
Spara prompt och modellversion
Förbättra reproducerbarhet
Schemalagd insamling och notifieringar
Kontinuerlig bevakning




