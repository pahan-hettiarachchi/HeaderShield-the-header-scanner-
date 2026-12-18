import streamlit as st
from scanner import scan, score, csv_report

st.set_page_config(page_title='HeaderShield', layout='wide')
st.title('HeaderShield | Web Security Header Analyzer')
st.caption('Basic header checks; not a vulnerability scanner.')

url = st.text_input('Authorized website URL', 'http://127.0.0.1:8000/protected')
allowed = st.checkbox('I own this site or have permission to test it.')

if st.button('Analyze website', type='primary', disabled=not allowed):
    st.session_state.pop('result', None)
    try:
        with st.spinner('Checking response headers...'):
            status, rows = scan(url)
        st.session_state['result'] = (url, status, rows)
    except (OSError, ValueError):
        st.error('Request failed. Check the URL, server and connection.')

if 'result' in st.session_state:
    target, status, rows = st.session_state['result']
    st.write(f'Scanned: {target} | HTTP status: {status}')

    if status != 200:
        st.warning('This is not a 200 response. Redirects are not followed.')

    a, b, c = st.columns(3)
    a.metric('Basic header score', f'{score(rows)}%')
    b.metric('Present', sum(r['Status'] == 'Present' for r in rows))
    c.metric('Missing', sum(r['Status'] == 'Missing' for r in rows))

    st.dataframe(rows, hide_index=True, use_container_width=True)
    st.caption('Present does not mean correctly configured. HTTP excludes HSTS.')
    st.download_button(
        'Export CSV',
        csv_report(rows),
        'headershield_report.csv',
        'text/csv'
    )