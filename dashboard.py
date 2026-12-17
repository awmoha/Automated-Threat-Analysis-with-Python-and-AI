
from datetime import date
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import re

import pandas as pd
import streamlit as st
from dotenv import load_dotenv

from storage import ThreatStorage
from collector import ThreatCollector
from analyzer import ThreatAnalyzer


# ==========================================
# KONFIGURATION
# ==========================================

load_dotenv(Path(__file__).parent / ".env")

st.set_page_config(
    page_title="Hotanalys Dashboard",
    page_icon="🛡️",
    layout="wide"
)

storage = ThreatStorage()


# ==========================================
# CVSS-FUNKTIONER
# ==========================================

def extract_cvss(text):
    """Extraherar uttryckligen angiven CVSS-poäng."""

    if not text:
        return None

    pattern = (
        r"\bCVSS"
        r"(?:\s+v?[234]\.[01])?"
        r"(?:[- ](?:poäng|score|base score))?"
        r"\s*[:=]?\s*"
        r"(\d{1,2}(?:[.,]\d+)?)"
    )

    scores = set()

    for match in re.finditer(
        pattern, str(text), re.IGNORECASE
    ):
        try:
            score = float(
                match.group(1).replace(",", ".")
            )

            if 0 <= score <= 10:
                scores.add(score)

        except ValueError:
            continue

    # Undvik att välja fel poäng om flera olika anges
    if len(scores) == 1:
        return scores.pop()

    return None


def get_cvss_level(score):
    """Returnerar allvarlighetsgrad enligt CVSS 3.x/4.0."""

    if score >= 9.0:
        return "Kritisk", "🔴"

    elif score >= 7.0:
        return "Hög", "🟠"

    elif score >= 4.0:
        return "Medel", "🟡"

    elif score > 0:
        return "Låg", "🟢"

    return "Ingen", "⚪"


def get_cvss(row):
    """Hämtar CVSS enligt källprioritet."""

    score = getattr(row, "cvss_score", None)
    version = getattr(row, "cvss_version", None)
    source = getattr(row, "cvss_source", None)

    # 1. CVSS från databasen
    if pd.notna(score):
        try:
            score = float(score)

            if 0 <= score <= 10:
                return (
                    score,
                    version if pd.notna(version) else None,
                    source if pd.notna(source)
                    else "Databas – okänd källa"
                )

        except (ValueError, TypeError):
            pass

    # 2. CVSS från originalinnehållet
    content = getattr(row, "content", "")
    score = extract_cvss(content)

    if score is not None:
        return (
            score,
            None,
            "Originalartikel – ej oberoende verifierad"
        )

    # 3. CVSS från AI-sammanfattningen
    summary = getattr(row, "summary", "")
    score = extract_cvss(summary)

    if score is not None:
        return (
            score,
            None,
            "AI-sammanfattning – ej verifierad"
        )

    # 4. CVSS saknas
    return None, None, None


# ==========================================
# KONTROLLPANEL
# ==========================================

st.sidebar.title("Kontrollpanel")

if st.sidebar.button(
    "🔄 Synkronisera / Hämta nya hot",
    type="primary"
):
    with st.spinner("Hämtar hot från informationskällor..."):

        try:
            collector = ThreatCollector()

            entries = collector.fetch_all()

            added, duplicates, failed = (
                storage.insert_entries(entries)
            )

            st.sidebar.success(
                f"Nya: {added} | "
                f"Dubbletter: {duplicates} | "
                f"Lagringsfel: {failed}"
            )

            if collector.errors:
                st.sidebar.warning(
                    "Källfel: " +
                    ", ".join(collector.errors)
                )

        except Exception as e:
            st.sidebar.error(
                f"Synkronisering misslyckades: "
                f"{type(e).__name__}"
            )


view = st.sidebar.radio(
    "Vy",
    [
        "Dashboard & Hotanalys",
        "IT-Forensik & Loggar"
    ]
)


# ==========================================
# IT-FORENSIK OCH LOGGAR
# ==========================================

if view == "IT-Forensik & Loggar":

    st.title("🔍 IT-Forensik & Loggar")

    st.markdown(
        "Systemloggar från insamling, databas "
        "och AI-analys."
    )

    logs_dir = Path(__file__).parent / "logs"

    files = sorted(
        logs_dir.glob("*.log*"),
        reverse=True
    )

    if files:

        path = st.selectbox(
            "Loggfil",
            files,
            format_func=lambda p: p.name
        )

        st.button("🔄 Uppdatera loggar")

        try:
            log_text = path.read_text(
                encoding="utf-8",
                errors="replace"
            )

            recent_logs = "".join(
                log_text.splitlines(
                    keepends=True
                )[-200:]
            )

            st.text_area(
                "Senaste 200 raderna",
                recent_logs,
                height=500
            )

        except OSError:
            st.error("Kunde inte läsa loggfilen.")

    else:
        st.info("Inga loggar hittades.")

    st.stop()


# ==========================================
# DASHBOARD
# ==========================================

st.title("🛡️ Automatiserad Hotanalys")

st.markdown(
    "Threat Intelligence med Python, OSINT, "
    "CVSS och Gemini AI."
)

df = storage.get_all_entries()

if df.empty:
    st.info("Synkronisera för att hämta hot.")
    st.stop()


# ==========================================
# KOMPATIBILITET MED ÄLDRE DATABAS
# ==========================================

default_columns = {
    "cvss_score": None,
    "cvss_version": None,
    "cvss_source": None,
    "cve_id": "",
    "summary": "",
    "recommendation": "",
    "analysis_status": "pending",
    "category": "Ej analyserat",
    "risk_score": None
}

for column, default in default_columns.items():

    if column not in df.columns:
        df[column] = default

df["risk_score"] = pd.to_numeric(
    df["risk_score"],
    errors="coerce"
)

df["analysis_status"] = (
    df["analysis_status"].fillna("pending")
)


# ==========================================
# FILTRERING
# ==========================================
# ==========================================
# FILTRERING
# ==========================================

with st.sidebar.form("filters"):

    st.subheader("🔍 Filtrering")

    source = st.selectbox(
        "Källa",
        ["Alla källor"] + storage.get_unique_sources()
    )

    keyword = st.text_input(
        "Sök nyckelord",
        placeholder="CVE, Microsoft, ransomware..."
    )

    category = st.selectbox(
        "Kategori",
        [
            "Alla kategorier",
            "Ej analyserat",
            "Ransomware",
            "Sårbarhet & CVE",
            "Skadlig kod",
            "Nätfiske & Social Engineering",
            "Övriga hot"
        ]
    )

    # Datumfilter
    today = date.today()

    start = st.date_input(
        "Från datum",
        value=date(2016, 1, 1),
        min_value=date(2016, 1, 1),
        max_value=today,
        format="YYYY/MM/DD"
    )

    end = st.date_input(
        "Till datum",
        value=today,
        min_value=date(2016, 1, 1),
        max_value=today,
        format="YYYY/MM/DD"
    )

    unknown = st.checkbox(
        "Inkludera okänt publiceringsdatum",
        True
    )

    limit = st.slider(
        "Antal artiklar att analysera",
        min_value=1,
        max_value=300,
        value=20
    )

    st.form_submit_button(
        "Kör filtrering",
        type="primary"
    )


# Kontrollera datumintervallet
if start > end:
    st.error("Från datum kan inte vara senare än till datum.")
    st.stop()


filtered = df.copy()
# Filtrera på källa

if source != "Alla källor":

    filtered = filtered[
        filtered["source"].eq(source)
    ]


# Filtrera på nyckelord

if keyword.strip():

    mask = pd.Series(
        False,
        index=filtered.index
    )

    for col in [
        "title",
        "content",
        "summary",
        "cve_id"
    ]:

        if col in filtered.columns:

            mask |= (
                filtered[col]
                .fillna("")
                .astype(str)
                .str.contains(
                    keyword.strip(),
                    case=False,
                    regex=False
                )
            )

    filtered = filtered[mask]


# Filtrera på kategori

if category == "Ej analyserat":

    filtered = filtered[
        filtered["analysis_status"].ne("done")
    ]

elif category != "Alla kategorier":

    filtered = filtered[
        filtered["category"].eq(category)
    ]


# Filtrera på datum

dates = pd.to_datetime(
    filtered["published"],
    format="mixed",
    utc=True,
    errors="coerce"
).dt.date

mask = dates.between(start, end)

if unknown:
    mask |= dates.isna()

filtered = filtered[mask]


# ==========================================
# STATISTIK
# ==========================================

valid = filtered[
    filtered["analysis_status"].eq("done")
    & filtered["risk_score"].between(1, 10)
]

critical = valid[
    valid["risk_score"].ge(8)
]

col1, col2, col3, col4 = st.columns(4)

col1.metric(
    "Totalt antal poster",
    len(filtered)
)

col2.metric(
    "Genomsnittlig AI-risk",
    f"{valid.risk_score.mean():.1f}/10"
    if not valid.empty else "—"
)

col3.metric(
    "Kritiska hot",
    len(critical)
)

col4.metric(
    "Analyserade poster",
    len(valid)
)

st.divider()


# ==========================================
# VISNINGSFILTER
# ==========================================

mode = st.radio(
    "Visa",
    [
        "Alla",
        "Kritiska",
        "Ej analyserade / fel"
    ],
    horizontal=True
)

if mode == "Kritiska":

    displayed = critical.copy()

elif mode == "Ej analyserade / fel":

    displayed = filtered[
        filtered["analysis_status"].ne("done")
    ].copy()

else:

    displayed = filtered.copy()


# ==========================================
# PARALLELL AI-ANALYS
# ==========================================

redo = st.checkbox(
    "Analysera även redan analyserade poster"
)

if st.button(
    "Kör AI-analys på visade poster",
    type="primary"
):

    pending = (
        displayed
        if redo
        else displayed[
            displayed["analysis_status"].ne("done")
        ]
    )

    rows = list(
        pending.head(limit).itertuples()
    )

    api_key = (
        os.getenv("GEMINI_API_KEY")
        or os.getenv("GOOGLE_API_KEY")
    )

    if not rows:

        st.info("Inga poster att analysera.")

    elif not api_key:

        st.error("API-nyckel saknas i .env.")

    else:

        progress = st.progress(0)
        status_text = st.empty()

        ok = 0
        errors = 0

        def run(row):

            analyzer = ThreatAnalyzer()

            result = analyzer.analyze(
                row.title,
                row.content
            )

            return row.id, result

        with ThreadPoolExecutor(
            max_workers=3
        ) as pool:

            futures = [
                pool.submit(run, row)
                for row in rows
            ]

            for i, future in enumerate(
                as_completed(futures),
                1
            ):

                try:

                    row_id, result = future.result()

                    storage.update_analysis(
                        row_id,
                        **result
                    )

                    if result.get(
                        "analysis_status"
                    ) == "done":

                        ok += 1

                    else:

                        errors += 1

                except Exception:

                    errors += 1

                progress.progress(
                    i / len(rows)
                )

                status_text.text(
                    f"Analyserar {i}/{len(rows)} "
                    f"| Lyckade: {ok} "
                    f"| Fel: {errors}"
                )

        st.session_state["analysis_message"] = (
            f"Lyckade analyser: {ok}. "
            f"Fel: {errors}."
        )

        st.rerun()


if "analysis_message" in st.session_state:

    st.info(
        st.session_state.pop(
            "analysis_message"
        )
    )


# ==========================================
# VISA HOT
# ==========================================

st.divider()

st.subheader(
    f"Aktuella hot ({len(displayed)})"
)

if displayed.empty:

    st.warning(
        "Inga hot matchar filtreringen."
    )

    st.stop()


# ==========================================
# PAGINATION
# ==========================================

page_size = st.selectbox(
    "Antal hot per sida",
    [10, 25, 50, 100],
    index=1
)

max_pages = max(
    1,
    (len(displayed) + page_size - 1)
    // page_size
)

if st.session_state.get("threat_page", 1) > max_pages:
    st.session_state["threat_page"] = 1

page = st.number_input(
    "Sida",
    min_value=1,
    max_value=max_pages,
    value=1,
    step=1,
    key="threat_page"
)

start_index = (page - 1) * page_size
end_index = page * page_size

st.caption(
    f"Sida {page} av {max_pages} | "
    f"Totalt {len(displayed)} hot"
)


# ==========================================
# VISA VARJE HOT
# ==========================================

for row in displayed.iloc[
    start_index:end_index
].itertuples():

    # AI-riskpoäng

    if (
        row.analysis_status == "done"
        and pd.notna(row.risk_score)
    ):

        risk = f"{int(row.risk_score)}/10"

        if row.risk_score >= 8:
            icon = "🔴"

        elif row.risk_score >= 6:
            icon = "🟠"

        elif row.risk_score >= 4:
            icon = "🟡"

        else:
            icon = "🟢"

    else:

        risk = "Ej bedömd"
        icon = "⚪"


    with st.expander(
        f"{icon} [{risk}] "
        f"{row.title} ({row.source})"
    ):

        # Kategori

        st.markdown(
            f"**Kategori:** {row.category}"
        )

        # Publiceringsdatum

        published = getattr(
            row, "published", None
        )

        st.markdown(
            f"**Publicerad:** "
            f"{published if pd.notna(published) and published else 'Okänt'}"
        )

        # Status

        status_names = {
            "done": "Analyserad",
            "pending": "Ej analyserad",
            "error": "Analys misslyckades"
        }

        status = status_names.get(
            row.analysis_status,
            row.analysis_status
        )

        st.markdown(
            f"**Status:** {status}"
        )

        # Hotnivå

        hotniva = getattr(
            row,
            "hotniva",
            "Ej analyserat"
        )

        st.markdown(
            f"**Hotnivå:** {hotniva}"
        )

        # CVE-ID

        cve_id = getattr(
            row,
            "cve_id",
            None
        )

        if pd.notna(cve_id) and cve_id:

            st.markdown(
                f"**CVE-ID:** {cve_id}"
            )

        # ==================================
        # CVSS
        # ==================================

        score, version, cvss_source = (
            get_cvss(row)
        )

        if score is not None:

            # CVSS 2.0 använder andra nivågränser
            if str(version).lstrip("v") == "2.0":

                st.markdown(
                    f"**CVSS:** {score:.1f}/10"
                )

            elif str(version).lstrip("v") in (
                "3.0", "3.1", "4.0"
            ):

                level, cvss_icon = (
                    get_cvss_level(score)
                )

                st.markdown(
                    f"**CVSS:** {cvss_icon} "
                    f"{score:.1f}/10 – {level}"
                )

            else:

                st.markdown(
                    f"**CVSS:** {score:.1f}/10"
                )

            if version:

                st.caption(
                    f"CVSS-version: {version}"
                )

            if cvss_source:

                st.caption(
                    f"CVSS-källa: {cvss_source}"
                )

                if "ej verifierad" in cvss_source:

                    st.caption(
                        "⚠️ Poängen är inte "
                        "verifierad mot NIST."
                    )

        else:

            st.markdown(
                "**CVSS:** Ej tillgängligt"
            )

        # AI-riskpoäng

        st.markdown(
            f"**AI-riskpoäng:** {risk}"
        )

        st.divider()

        # Sammanfattning

        summary = getattr(
            row, "summary", ""
        )

        if pd.isna(summary) or not summary:

            summary = getattr(
                row,
                "content",
                "Ingen sammanfattning."
            )

        st.markdown("**Sammanfattning:**")
        st.write(summary)

        # Rekommendation

        recommendation = getattr(
            row,
            "recommendation",
            ""
        )

        if (
            pd.isna(recommendation)
            or not recommendation
        ):

            recommendation = (
                "Ingen rekommendation ännu."
            )

        st.markdown("**Rekommendation:**")
        st.write(recommendation)

        # Originalartikel

        link = getattr(
            row,
            "link",
            ""
        )

        if isinstance(link, str) and link.startswith(
            ("https://", "http://")
        ):

            st.link_button(
                "Läs originalartikel",
                link
            )
