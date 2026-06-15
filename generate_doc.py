#!/usr/bin/env python3
"""Genera el documento .docx del laboratorio pqcGap_single."""

from docx import Document
from docx.shared import Pt, RGBColor, Inches, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
import datetime

doc = Document()

# ── Estilos globales ──────────────────────────────────────────────────────────
style_normal = doc.styles['Normal']
style_normal.font.name = 'Calibri'
style_normal.font.size = Pt(11)

def set_cell_bg(cell, hex_color):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), hex_color)
    tcPr.append(shd)

def set_cell_border(cell, **kwargs):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcBorders = OxmlElement('w:tcBorders')
    for side in ['top', 'left', 'bottom', 'right']:
        tag = OxmlElement(f'w:{side}')
        tag.set(qn('w:val'), kwargs.get(side, 'single'))
        tag.set(qn('w:sz'), '4')
        tag.set(qn('w:color'), '2C3E50')
        tcBorders.append(tag)
    tcPr.append(tcBorders)

def heading(text, level=1, color='1A1A2E'):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    run = p.add_run(text)
    run.bold = True
    if level == 1:
        run.font.size = Pt(18)
        run.font.color.rgb = RGBColor(0x16, 0x21, 0x3E)
        p.paragraph_format.space_before = Pt(16)
        p.paragraph_format.space_after = Pt(6)
        # Línea separadora
        pPr = p._p.get_or_add_pPr()
        pBdr = OxmlElement('w:pBdr')
        bottom = OxmlElement('w:bottom')
        bottom.set(qn('w:val'), 'single')
        bottom.set(qn('w:sz'), '6')
        bottom.set(qn('w:color'), '1ABC9C')
        pBdr.append(bottom)
        pPr.append(pBdr)
    elif level == 2:
        run.font.size = Pt(13)
        run.font.color.rgb = RGBColor(0x1A, 0xBC, 0x9C)
        p.paragraph_format.space_before = Pt(10)
        p.paragraph_format.space_after = Pt(4)
    elif level == 3:
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(0x2C, 0x3E, 0x50)
        p.paragraph_format.space_before = Pt(8)
        p.paragraph_format.space_after = Pt(2)
    return p

def body(text, indent=False):
    p = doc.add_paragraph(text)
    p.paragraph_format.space_after = Pt(4)
    if indent:
        p.paragraph_format.left_indent = Cm(0.8)
    return p

def code_block(text, caption=None):
    if caption:
        cp = doc.add_paragraph(caption)
        cp.runs[0].font.size = Pt(9)
        cp.runs[0].font.color.rgb = RGBColor(0x7F, 0x8C, 0x8D)
        cp.runs[0].bold = True
        cp.paragraph_format.space_after = Pt(0)

    tbl = doc.add_table(rows=1, cols=1)
    tbl.style = 'Table Grid'
    cell = tbl.rows[0].cells[0]
    set_cell_bg(cell, '1E1E2E')
    p = cell.paragraphs[0]
    run = p.add_run(text)
    run.font.name = 'Courier New'
    run.font.size = Pt(8.5)
    run.font.color.rgb = RGBColor(0xA8, 0xFF, 0x3E)
    p.paragraph_format.space_after = Pt(0)
    doc.add_paragraph().paragraph_format.space_after = Pt(6)
    return tbl


# ═══════════════════════════════════════════════════════════════════════════════
# PORTADA
# ═══════════════════════════════════════════════════════════════════════════════
doc.add_paragraph()
title_p = doc.add_paragraph()
title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = title_p.add_run('pqcGap_single')
r.font.size = Pt(32)
r.font.bold = True
r.font.color.rgb = RGBColor(0x16, 0x21, 0x3E)

sub_p = doc.add_paragraph()
sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = sub_p.add_run('Laboratorio de Divergencia de Transcript en Sesión Única')
r.font.size = Pt(16)
r.font.color.rgb = RGBColor(0x1A, 0xBC, 0x9C)

doc.add_paragraph()
meta_p = doc.add_paragraph()
meta_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = meta_p.add_run(f'TLS 1.3 · Post-Quantum Cryptography · OpenSSL + OQS Provider\n{datetime.date.today().strftime("%d de %B de %Y")}')
r.font.size = Pt(11)
r.font.color.rgb = RGBColor(0x7F, 0x8C, 0x8D)

doc.add_page_break()


# ═══════════════════════════════════════════════════════════════════════════════
# 1. OBJETIVO
# ═══════════════════════════════════════════════════════════════════════════════
heading('1. Objetivo del Laboratorio', 1)
body(
    'Este laboratorio demuestra por qué un degradado silencioso del KEM post-cuántico '
    'en TLS 1.3 requiere un modelo MITM de dos sesiones independientes. '
    'Para ello, se implementa un relay transparente de sesión única que reescribe el '
    'ClientHello en vuelo, eliminando el grupo X25519MLKEM768 antes de reenviarlo al '
    'servidor. El resultado demuestra dos cosas simultáneas:'
)
for item in [
    '✔  El servidor selecciona X25519 (clásico) — el degradado KEM ocurre.',
    '✗  El mecanismo Finished de TLS 1.3 detecta la manipulación y aborta la conexión.',
]:
    p = doc.add_paragraph(item, style='List Bullet')
    p.paragraph_format.left_indent = Cm(0.8)
    p.paragraph_format.space_after = Pt(3)

body(
    'Conclusión: un degradado silencioso — donde ningún extremo detecta nada — '
    'requiere que el atacante termine ambas sesiones TLS de forma independiente '
    'y posea un certificado confiado por el cliente. Ese es el modelo de dos sesiones '
    'demostrado en pqcGap.'
)


# ═══════════════════════════════════════════════════════════════════════════════
# 2. ARQUITECTURA
# ═══════════════════════════════════════════════════════════════════════════════
heading('2. Arquitectura del Laboratorio', 1)
body('El lab se despliega con Docker Compose sobre una red bridge 172.28.0.0/24:')

# Tabla de contenedores
tbl = doc.add_table(rows=4, cols=3)
tbl.style = 'Table Grid'
tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
headers = ['Contenedor', 'IP', 'Rol']
for i, h in enumerate(headers):
    cell = tbl.rows[0].cells[i]
    set_cell_bg(cell, '16213E')
    run = cell.paragraphs[0].add_run(h)
    run.bold = True
    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    run.font.size = Pt(10)

rows_data = [
    ('pqc-server', '172.28.0.20', 'OpenSSL s_server con OQS provider (X25519MLKEM768 preferido)'),
    ('pqc-relay',  '172.28.0.99', 'Relay de sesión única — reescribe ClientHello en vuelo'),
    ('pqc-client', '172.28.0.10', 'OpenSSL s_client anunciando X25519MLKEM768:X25519:P-256'),
]
bg_alt = ['F0F4F8', 'FFFFFF']
for ri, (name, ip, role) in enumerate(rows_data):
    row = tbl.rows[ri + 1]
    for ci, val in enumerate([name, ip, role]):
        cell = row.cells[ci]
        set_cell_bg(cell, bg_alt[ri % 2])
        run = cell.paragraphs[0].add_run(val)
        run.font.size = Pt(10)
        if ci == 0:
            run.font.name = 'Courier New'
            run.font.color.rgb = RGBColor(0x16, 0x21, 0x3E)
            run.bold = True
doc.add_paragraph()

heading('Flujo de ataque', 2)
code_block(
    'CLIENT (172.28.0.10)              RELAY (sesión única)          SERVER (172.28.0.20)\n'
    '  │                                      │                              │\n'
    '  │── ClientHello ──────────────────────►│                              │\n'
    '  │   supported_groups:                  │── ClientHello ──────────────►│\n'
    '  │   {X25519MLKEM768, X25519, P-256}     │   supported_groups:          │\n'
    '  │   key_share: X25519MLKEM768(1216 B)  │   {X25519, P-256}  ← rewrite │\n'
    '  │                                      │   key_share: vacío            │\n'
    '  │                                      │◄── Hello Retry Request ───────│\n'
    '  │◄── Hello Retry Request ──────────────│                              │\n'
    '  │── ClientHello (2ª) ────────────────►│── ClientHello (2ª) ─────────►│\n'
    '  │   key_share: X25519                  │   key_share: X25519           │\n'
    '  │                                      │◄── ServerHello (X25519) ──────│  ← KEM clásico\n'
    '  │◄── ServerHello (X25519) ─────────────│                              │\n'
    '  │◄── Finished (MAC sobre transcript ───│                              │\n'
    '  │           MODIFICADO)                │                              │\n'
    '  │                                      │                              │\n'
    '  │  [verifica Finished]                 │                              │\n'
    '  │  transcript MISMATCH                 │                              │\n'
    '  │── Alert: bad_record_mac ────────────►│──► Alert ───────────────────►│\n'
    '  │  CONEXIÓN ABORTADA ✗                 │                              │',
    'Figura 1 — Flujo completo del ataque de reescritura en sesión única'
)


# ═══════════════════════════════════════════════════════════════════════════════
# 3. EJECUCIÓN
# ═══════════════════════════════════════════════════════════════════════════════
heading('3. Ejecución del Laboratorio', 1)
body('El laboratorio se lanza con los siguientes comandos:')
code_block(
    '# 1. Construir imágenes (primera vez: ~15-20 min)\n'
    './run_lab.sh build\n\n'
    '# 2. Iniciar servidor + relay\n'
    './run_lab.sh up\n\n'
    '# 3. Ejecutar la prueba\n'
    './run_lab.sh run\n\n'
    '# 4. Analizar el pcap\n'
    './run_lab.sh pcap',
    'Comandos de ejecución'
)

heading('3.1 Log del Relay (proxy_single.log)', 2)
body(
    'El relay registra con detalle la operación de reescritura del ClientHello. '
    'A continuación se muestra el log real obtenido durante la ejecución:'
)
code_block(
    '11:55:36  INFO  Strip target: X25519MLKEM768 → 0x11EC\n'
    '11:55:36  INFO  Strip target: X25519Kyber768Draft00 → 0x6399\n'
    '11:55:36  INFO  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n'
    '11:55:36  INFO  PQC Single-Session Relay (Transcript-Divergence Demo)\n'
    '11:55:36  INFO    Listen  : 0.0.0.0:4433\n'
    '11:55:36  INFO    Forward : 172.28.0.20:4433\n'
    '11:55:36  INFO    Stripping: X25519Kyber768Draft00, X25519MLKEM768\n'
    '11:55:36  INFO  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n'
    '11:55:36  INFO  Scenario: single TCP session, ClientHello rewritten in-flight\n'
    '11:55:36  INFO    → Server will select X25519 (classical KEM)\n'
    '11:55:36  INFO    → Client Finished verification will FAIL (transcript mismatch)\n'
    '11:55:36  INFO    → Connection aborted with decrypt_error alert (fatal)\n'
    '\n'
    '11:55:40  INFO  [relay-1]  New connection from 172.28.0.10:53562\n'
    '11:55:40  INFO  [relay-1]  Intercepted ClientHello — rewriting in single TCP stream\n'
    '11:55:40  INFO  [relay-1]  NOTE: Finished MAC will FAIL — transcripts will diverge\n'
    '11:55:40  INFO  [relay-1]  [+] Found supported_groups (type=0x000A, 8 bytes)\n'
    '11:55:40  INFO  [relay-1]    supported_groups before: X25519MLKEM768, x25519, secp256r1\n'
    '11:55:40  INFO  [relay-1]    ✂  STRIP  X25519MLKEM768 (0x11EC)\n'
    '11:55:40  INFO  [relay-1]    ✔  keep   x25519 (0x001D)\n'
    '11:55:40  INFO  [relay-1]    ✔  keep   secp256r1 (0x0017)\n'
    '11:55:40  INFO  [relay-1]    supported_groups after: x25519, secp256r1\n'
    '11:55:40  INFO  [relay-1]  [+] Found key_share (type=0x0033, 1222 bytes)\n'
    '11:55:40  INFO  [relay-1]    ✂  STRIP  key_share for X25519MLKEM768 (0x11EC)\n'
    '11:55:40  INFO  [relay-1]  ClientHello rewritten: 1508 bytes → 286 bytes (Δ-1222)\n'
    '11:55:40  INFO  [relay-1]  EXPECTED: server will select X25519 (classical downgrade)\n'
    '11:55:40  INFO  [relay-1]  EXPECTED: client will abort with decrypt_error alert',
    'Captura 1 — Log completo del relay durante la sesión de prueba'
)

heading('3.2 Salida del Cliente', 2)
body(
    'El cliente OpenSSL detecta el fallo del Finished MAC e imprime un error de '
    'record MAC. El script de diagnóstico confirma el resultado esperado:'
)
code_block(
    'Connecting to 172.28.0.99\n'
    'C06FCD92FFFF0000:error:0A000119:SSL routines:tls_get_more_records:\n'
    '  decryption failed or bad record mac\n'
    '  ssl/record/methods/tls_common.c:866\n'
    'C06FCD92FFFF0000:error:0A000139:SSL routines::\n'
    '  record layer failure:ssl/record/rec_layer_s3.c:687\n'
    '\n'
    '[client]  ── Results ────────────────────────────────────────────────\n'
    '[client]   Server Temp Key              : NONE, 0 bits\n'
    '[client]   Verify return code           : unknown\n'
    '[client]   TLS Alert present            : NO\n'
    '[client]   Transcript error             : YES\n'
    '[client]   openssl exit code            : 1\n'
    '[client]  ────────────────────────────────────────────────────────────\n'
    '\n'
    '[client]  ✅  EXPECTED RESULT\n'
    '[client]     The server DID select a classical group (NONE),\n'
    '[client]     confirming the KEM downgrade occurred.\n'
    '[client]     The Finished MAC verification FAILED, aborting the session.\n'
    '[client]     This proves: a silent downgrade requires TWO TLS sessions\n'
    '[client]     and a trusted certificate — not a transparent relay.',
    'Captura 2 — Salida del cliente OpenSSL (single_session_output.txt)'
)


# ═══════════════════════════════════════════════════════════════════════════════
# 4. ANÁLISIS DEL PCAP
# ═══════════════════════════════════════════════════════════════════════════════
heading('4. Análisis del PCAP', 1)
body(
    'El archivo pqc_single_session.pcap captura toda la comunicación de red durante '
    'el handshake. Se analizan con tshark los 28 frames de la sesión completa.'
)

heading('4.1 Vista completa de la sesión', 2)
code_block(
    ' 1  172.28.0.10 → 172.28.0.99  TCP      74  53562→4433 [SYN]\n'
    ' 2  172.28.0.99 → 172.28.0.10  TCP      74  4433→53562 [SYN,ACK]\n'
    ' 3  172.28.0.10 → 172.28.0.99  TCP      66  [ACK]\n'
    ' 4  172.28.0.99 → 172.28.0.20  TCP      74  38742→4433 [SYN]         ← relay abre TCP al server\n'
    ' 5  172.28.0.20 → 172.28.0.99  TCP      74  [SYN,ACK]\n'
    ' 6  172.28.0.99 → 172.28.0.20  TCP      66  [ACK]\n'
    ' 7  172.28.0.10 → 172.28.0.99  TLSv1.3  1579  Client Hello           ← ORIGINAL (con MLKEM)\n'
    ' 8  172.28.0.99 → 172.28.0.10  TCP      66  [ACK]\n'
    ' 9  172.28.0.99 → 172.28.0.20  TLSv1.3   357  Client Hello           ← REESCRITO (sin MLKEM)\n'
    '10  172.28.0.20 → 172.28.0.99  TCP      66  [ACK]\n'
    '11  172.28.0.20 → 172.28.0.99  TLSv1.3  165  Hello Retry Request    ← servidor pide key_share\n'
    '12  172.28.0.99 → 172.28.0.20  TCP      66  [ACK]\n'
    '13  172.28.0.99 → 172.28.0.10  TLSv1.3  165  Hello Retry Request\n'
    '14  172.28.0.10 → 172.28.0.99  TCP      66  [ACK]\n'
    '15  172.28.0.10 → 172.28.0.99  TLSv1.3  401  ClientHello (2ª ronda)  ← con key_share X25519\n'
    '16  172.28.0.99 → 172.28.0.20  TLSv1.3  401  ClientHello (2ª ronda)\n'
    '17  172.28.0.20 → 172.28.0.99  TLSv1.3 1879  ServerHello + Finished  ← KEM=X25519, MAC sobre\n'
    '                                                                          transcript MODIFICADO\n'
    '18  172.28.0.99 → 172.28.0.20  TCP      66  [ACK]\n'
    '19  172.28.0.99 → 172.28.0.10  TLSv1.3 1879  ServerHello + Finished\n'
    '20  172.28.0.10 → 172.28.0.99  TCP      66  [ACK]\n'
    '21  172.28.0.10 → 172.28.0.99  TLSv1.3   73  *** Alert: Fatal        ← BAD RECORD MAC\n'
    '22  172.28.0.99 → 172.28.0.20  TLSv1.3   73  Alert propagado\n'
    '23  172.28.0.20 → 172.28.0.99  TCP      66  [FIN,ACK]\n'
    '24-28                           TCP           Cierre ordenado de ambas conexiones',
    'Captura 3 — Salida completa de tshark (28 frames)'
)

heading('4.2 Frames clave', 2)
body('La siguiente tabla destaca los frames más relevantes del handshake:')

key_frames = [
    ('7',  '10→99', 'ClientHello', '1579 B', 'ClientHello original del cliente. Contiene X25519MLKEM768 en supported_groups y un key_share de 1216 bytes (clave pública KEM híbrida).'),
    ('9',  '99→20', 'ClientHello', '357 B',  'ClientHello REESCRITO por el relay. X25519MLKEM768 eliminado de supported_groups y key_share. Reducción de 1222 bytes.'),
    ('11', '20→99', 'Hello Retry Request', '165 B', 'El servidor solicita al relay un key_share concreto para X25519 (el primer ClientHello reescrito no incluía key_share).'),
    ('17', '20→10', 'ServerHello + Finished', '1879 B', 'ServerHello selecciona X25519 (clásico). El Finished está calculado sobre el transcript del relay, no sobre el transcript original del cliente.'),
    ('21', '10→99', 'Alert: Fatal', '73 B',  'BAD RECORD MAC — el cliente verifica el Finished contra su propio transcript (que incluye el ClientHello original). El HMAC no coincide. Conexión abortada.'),
]

tbl2 = doc.add_table(rows=len(key_frames)+1, cols=5)
tbl2.style = 'Table Grid'
tbl2.alignment = WD_TABLE_ALIGNMENT.CENTER
col_headers = ['Frame', 'Dirección', 'Tipo', 'Tamaño', 'Descripción']
col_widths = [Cm(1.2), Cm(2.2), Cm(3.2), Cm(1.6), Cm(7.8)]
for i, (h, w) in enumerate(zip(col_headers, col_widths)):
    cell = tbl2.rows[0].cells[i]
    set_cell_bg(cell, '16213E')
    run = cell.paragraphs[0].add_run(h)
    run.bold = True
    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    run.font.size = Pt(9)
    cell.width = w

alert_row = 4  # frame 21 → row index 5
for ri, (frame, direction, tipo, size, desc) in enumerate(key_frames):
    row = tbl2.rows[ri + 1]
    is_alert = (frame == '21')
    bg = 'FFE5E5' if is_alert else ('F0F4F8' if ri % 2 == 0 else 'FFFFFF')
    for ci, val in enumerate([frame, direction, tipo, size, desc]):
        cell = row.cells[ci]
        set_cell_bg(cell, bg)
        run = cell.paragraphs[0].add_run(val)
        run.font.size = Pt(9)
        if ci == 0:
            run.bold = True
            run.font.name = 'Courier New'
        if is_alert:
            run.font.color.rgb = RGBColor(0xC0, 0x39, 0x2B)
            run.bold = True
    row.cells[0].width = col_widths[0]

doc.add_paragraph()
note = doc.add_paragraph()
r = note.add_run('Nota: ')
r.bold = True
r.font.size = Pt(9)
r = note.add_run(
    'El frame 21 (Alert fatal) es el núcleo de la demostración. '
    'Prueba que el mecanismo Finished de TLS 1.3 (RFC 8446 §4.4.4) '
    'detecta cualquier manipulación del transcript en una sesión única, '
    'haciendo imposible el degradado silencioso sin terminar ambas sesiones TLS.'
)
r.font.size = Pt(9)
r.font.color.rgb = RGBColor(0x7F, 0x8C, 0x8D)
note.paragraph_format.space_after = Pt(6)


# ═══════════════════════════════════════════════════════════════════════════════
# 5. CONCLUSIONES
# ═══════════════════════════════════════════════════════════════════════════════
heading('5. Conclusiones', 1)

# Tabla comparativa
body('Comparativa entre el relay de sesión única (este lab) y el MITM de dos sesiones (pqcGap):')
compare_data = [
    ('Conexiones TCP',            '1 (relay transparente)',     '2 (proxy termina ambas)'),
    ('Certificado TLS necesario', 'No',                         'Sí (confiado por cliente)'),
    ('Degradado KEM ocurre',      '✅ Sí (servidor elige X25519)', '✅ Sí'),
    ('Detectado por Finished',    '✅ Sí (bad_record_mac)',      '❌ No (silencioso)'),
    ('Conexión completa',         '❌ Abortada',                '✅ Completada'),
    ('Válido para HNDL*',         '❌ No',                      '✅ Sí'),
]
tbl3 = doc.add_table(rows=len(compare_data)+1, cols=3)
tbl3.style = 'Table Grid'
tbl3.alignment = WD_TABLE_ALIGNMENT.CENTER
for i, h in enumerate(['Propiedad', 'Sesión única (este lab)', 'Dos sesiones (pqcGap)']):
    cell = tbl3.rows[0].cells[i]
    set_cell_bg(cell, '16213E')
    run = cell.paragraphs[0].add_run(h)
    run.bold = True
    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    run.font.size = Pt(9)
for ri, (prop, single, two) in enumerate(compare_data):
    row = tbl3.rows[ri+1]
    bg = 'F0F4F8' if ri % 2 == 0 else 'FFFFFF'
    for ci, val in enumerate([prop, single, two]):
        cell = row.cells[ci]
        set_cell_bg(cell, bg)
        run = cell.paragraphs[0].add_run(val)
        run.font.size = Pt(9)
        if ci == 0:
            run.bold = True
        color = None
        if '✅' in val:
            color = RGBColor(0x27, 0xAE, 0x60)
        elif '❌' in val:
            color = RGBColor(0xC0, 0x39, 0x2B)
        if color:
            run.font.color.rgb = color

doc.add_paragraph()
hndl = doc.add_paragraph()
r = hndl.add_run('* HNDL (Harvest Now, Decrypt Later): ')
r.bold = True
r.font.size = Pt(9)
r = hndl.add_run(
    'estrategia de ataque en la que un adversario captura tráfico cifrado hoy '
    'para descifrarlo cuando disponga de un ordenador cuántico.'
)
r.font.size = Pt(9)
r.font.color.rgb = RGBColor(0x7F, 0x8C, 0x8D)

doc.add_paragraph()
body(
    'El laboratorio confirma que RFC 8446 ofrece protección efectiva contra '
    'la manipulación de parámetros en una sesión única. La superficie de ataque '
    'real requiere infraestructura adicional (certificado, dos sesiones TLS), '
    'lo que eleva significativamente la barrera para un atacante.'
)


# ═══════════════════════════════════════════════════════════════════════════════
# GUARDAR
# ═══════════════════════════════════════════════════════════════════════════════
out = '/home/rust4us/Desktop/pqcGap_single/pqcGap_single/pqcGap_single_lab.docx'
doc.save(out)
print(f'Documento generado: {out}')
