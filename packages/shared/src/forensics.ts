import type { FileForensicResult, ForensicSignal } from "./response.js";

const SUSPICIOUS_AUDIO_SYNTH_MARKERS = [
  "elevenlabs",
  "coqui",
  "xtts",
  "bark",
  "suno",
  "udio",
  "play.ht",
  "murf",
  "resemble",
  "voice.ai",
  "rvc",
];

const AUDIO_EDITOR_MARKERS = ["audacity", "lavf", "ffmpeg", "adobe audition", "garageband"];

const PDF_ACTIVE_ACTION_TAGS = [
  { key: "/JavaScript", label: "Script JavaScript embutido" },
  { key: "/JS", label: "Bloco JS ativo" },
  { key: "/OpenAction", label: "Ação automática ao abrir" },
  { key: "/AA", label: "Ação adicional automática" },
  { key: "/Launch", label: "Comando externo /Launch" },
  { key: "/EmbeddedFile", label: "Arquivo anexo embutido" },
  { key: "/RichMedia", label: "Mídia interativa embutida" },
];

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function decodeLatin1(bytes: Uint8Array, limit = 524_288): string {
  const slice = bytes.byteLength > limit ? bytes.subarray(0, limit) : bytes;
  return new TextDecoder("latin1").decode(slice);
}

function decodeUtf8Loose(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

function extractPdfField(text: string, key: string): string | undefined {
  const escaped = key.replace("/", "\\/");
  const literalRegex = new RegExp(`${escaped}\\s*\\(([^()]{1,200})\\)`, "i");
  const literalMatch = literalRegex.exec(text);
  if (literalMatch?.[1]) {
    return literalMatch[1].replace(/[^\x20-\x7EÀ-ÿ]/g, "").trim();
  }
  const hexRegex = new RegExp(`${escaped}\\s*<([0-9A-Fa-f]{4,240})>`, "i");
  const hexMatch = hexRegex.exec(text);
  if (hexMatch?.[1]) {
    const hex = hexMatch[1];
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      out[i / 2] = Number.parseInt(hex.slice(i, i + 2), 16);
    }
    return decodeUtf8Loose(out).replace(/\0/g, "").trim();
  }
  return undefined;
}

function detectC2pa(textLower: string): boolean {
  return textLower.includes("c2pa") || textLower.includes("jumb");
}

export async function inspectPdfBytes(
  bytes: Uint8Array,
  fileName = "documento.pdf",
): Promise<FileForensicResult> {
  const sha256 = await sha256Hex(bytes);
  const head = decodeLatin1(bytes);
  const tail =
    bytes.byteLength > 524_288 ? decodeLatin1(bytes.subarray(bytes.byteLength - 262_144)) : "";
  const combined = `${head}\n${tail}`;
  const lower = combined.toLowerCase();

  const isPdfHeader = head.startsWith("%PDF-");
  const signals: ForensicSignal[] = [];

  if (!isPdfHeader) {
    signals.push({
      id: "invalid_pdf_magic",
      severity: "high",
      label: "Cabeçalho PDF ausente",
      detail: "O arquivo não inicia com a assinatura %PDF-. Pode estar corrompido ou disfarçado.",
    });
  }

  const metadata: Record<string, string> = {};
  for (const field of ["Producer", "Creator", "Author", "Title", "CreationDate", "ModDate"]) {
    const value = extractPdfField(combined, `/${field}`);
    if (value) {
      metadata[field] = value;
    }
  }

  const activeTagsFound: string[] = [];
  for (const tag of PDF_ACTIVE_ACTION_TAGS) {
    if (combined.includes(tag.key)) {
      activeTagsFound.push(tag.label);
    }
  }

  const hasEmbeddedScriptsOrActions = activeTagsFound.length > 0;
  if (hasEmbeddedScriptsOrActions) {
    signals.push({
      id: "pdf_active_actions",
      severity: "high",
      label: "Comandos ou scripts ativos detectados no PDF",
      detail: `Elementos encontrados: ${activeTagsFound.join(", ")}. Documentos informativos não devem executar ações automáticas.`,
    });
  }

  const uris = Array.from(combined.matchAll(/\/URI\s*\((https?:\/\/[^)\s]{4,180})\)/gi)).map(
    (m) => m[1] ?? "",
  );
  if (uris.length > 0) {
    metadata["EmbeddedURIs"] = Array.from(new Set(uris)).slice(0, 5).join(", ");
    signals.push({
      id: "pdf_embedded_links",
      severity: "warning",
      label: "Links externos embutidos no documento",
      detail: `Foram encontrados ${uris.length} link(s) clicável(is) dentro do PDF. Confira cada endereço no verificador antes de abrir.`,
    });
  }

  if (
    metadata["CreationDate"] &&
    metadata["ModDate"] &&
    metadata["CreationDate"] !== metadata["ModDate"]
  ) {
    signals.push({
      id: "pdf_modified_after_creation",
      severity: "warning",
      label: "Documento modificado após criação inicial",
      detail: `CreationDate (${metadata["CreationDate"]}) difere de ModDate (${metadata["ModDate"]}).`,
    });
  }

  const hasDigitalSignatureStructure =
    combined.includes("/ByteRange") &&
    (combined.includes("/Type /Sig") || combined.includes("/Type/Sig"));
  if (hasDigitalSignatureStructure) {
    signals.push({
      id: "pdf_signature_present",
      severity: "info",
      label: "Estrutura de assinatura PDF encontrada",
      detail:
        "O arquivo contém blocos /Sig e /ByteRange. Ainda assim, confirme se o hash SHA-256 consta no Registro Oficial.",
    });
  }

  const hasC2paManifest = detectC2pa(lower);
  if (hasC2paManifest) {
    signals.push({
      id: "c2pa_manifest_detected",
      severity: "info",
      label: "Marcador C2PA/JUMBF detectado",
      detail: "O arquivo traz metadados de proveniência C2PA.",
    });
  }

  if (signals.length === 0) {
    signals.push({
      id: "pdf_clean_structure",
      severity: "info",
      label: "Sem scripts ativos detectados",
      detail:
        "Nenhum script ou comando automático foi encontrado na inspeção local. Confirme o SHA-256 contra o registro oficial.",
    });
  }

  return {
    fileType: "pdf",
    fileName,
    byteLength: bytes.byteLength,
    sha256,
    container: isPdfHeader ? head.slice(0, 8) : "unknown",
    metadata,
    hasEmbeddedScriptsOrActions,
    hasDigitalSignatureStructure,
    hasC2paManifest,
    signals,
    summary: hasEmbeddedScriptsOrActions
      ? "Inspeção local encontrou ações automáticas ou scripts no PDF. Trate com cautela e valide o SHA-256 no registro."
      : "Inspeção local concluída no navegador (zero upload). Compare o hash SHA-256 com o registro oficial para confirmar autenticidade.",
  };
}

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  if (offset + length > bytes.byteLength) return "";
  return String.fromCharCode(...bytes.subarray(offset, offset + length));
}

function parseAudioMetadata(bytes: Uint8Array): {
  container: string;
  metadata: Record<string, string>;
} {
  const metadata: Record<string, string> = {};
  const header3 = readAscii(bytes, 0, 3);
  const header4 = readAscii(bytes, 0, 4);
  const ftyp = readAscii(bytes, 4, 4);

  let container = "audio/raw";
  if (header3 === "ID3" || (bytes[0] === 0xff && ((bytes[1] ?? 0) & 0xe0) === 0xe0)) {
    container = "MP3 / ID3";
  } else if (header4 === "RIFF" && readAscii(bytes, 8, 4) === "WAVE") {
    container = "WAV / RIFF";
  } else if (ftyp === "ftyp") {
    container = "MP4 / M4A";
  } else if (header4 === "OggS") {
    container = "OGG";
  }

  const searchable = decodeLatin1(bytes, 262_144);
  const framePatterns: Array<[string, RegExp]> = [
    ["Encoder", /(?:TSSE|TENC|ISFT|©too)[^A-Za-z0-9]{1,12}([A-Za-z0-9 ._:/()-]{3,80})/],
    ["Title", /(?:TIT2|INAM|©nam)[^A-Za-z0-9À-ÿ]{1,12}([A-Za-z0-9 À-ÿ._:/()-]{2,80})/],
    ["Artist", /(?:TPE1|IART|©ART)[^A-Za-z0-9À-ÿ]{1,12}([A-Za-z0-9 À-ÿ._:/()-]{2,80})/],
    ["Software", /(?:Lavf[0-9.]+|Audacity[0-9. ]*|ElevenLabs[^ \r\n\t;]{0,30}|FFmpeg[^ \r\n\t;]{0,30})/i],
  ];

  for (const [label, regex] of framePatterns) {
    const match = regex.exec(searchable);
    const extracted = (match?.[1] ?? match?.[0] ?? "").trim();
    if (extracted.length >= 2) {
      metadata[label] = extracted;
    }
  }

  return { container, metadata };
}

export async function inspectAudioBytes(
  bytes: Uint8Array,
  fileName = "audio.mp3",
): Promise<FileForensicResult> {
  const sha256 = await sha256Hex(bytes);
  const { container, metadata } = parseAudioMetadata(bytes);
  const searchableLower = decodeLatin1(bytes, 524_288).toLowerCase();
  const signals: ForensicSignal[] = [];

  const matchedSynth = SUSPICIOUS_AUDIO_SYNTH_MARKERS.filter((marker) =>
    searchableLower.includes(marker),
  );
  if (matchedSynth.length > 0) {
    metadata["ProvenanceHint"] = matchedSynth.join(", ");
    signals.push({
      id: "audio_synth_metadata_marker",
      severity: "high",
      label: "Marcador de ferramenta de síntese/voz por IA nos metadados",
      detail: `Metadados citam: ${matchedSynth.join(", ")}. Confirme a identidade do remetente via Código de Sessão ao vivo.`,
    });
  }

  const matchedEditor = AUDIO_EDITOR_MARKERS.filter((marker) => searchableLower.includes(marker));
  if (matchedEditor.length > 0) {
    signals.push({
      id: "audio_editor_reencoded",
      severity: "warning",
      label: "Áudio reprocessado em editor ou encoder",
      detail: `Encoder/software identificado nos metadados: ${matchedEditor.join(", ")}. Metadados podem indicar edição posterior.`,
    });
  }

  const hasC2paManifest = detectC2pa(searchableLower);
  if (hasC2paManifest) {
    signals.push({
      id: "c2pa_manifest_detected",
      severity: "info",
      label: "Marcador C2PA/JUMBF encontrado",
      detail: "Há indicação de bloco C2PA no arquivo de áudio.",
    });
  } else {
    signals.push({
      id: "audio_no_c2pa",
      severity: "info",
      label: "Sem manifesto criptográfico C2PA embutido",
      detail:
        "Áudios sem C2PA e sem hash no Registro Oficial não provam autoria por si sós. Em ligação ou áudio de assessor, peça o Código de Sessão Dinâmico.",
    });
  }

  return {
    fileType: "audio",
    fileName,
    byteLength: bytes.byteLength,
    sha256,
    container,
    metadata,
    hasEmbeddedScriptsOrActions: false,
    hasDigitalSignatureStructure: false,
    hasC2paManifest,
    signals,
    summary:
      matchedSynth.length > 0
        ? "Os metadados do áudio citam ferramentas de síntese/IA. Não confie apenas na voz: valide pelo Código de Sessão e hash oficial."
        : "Áudio inspecionado localmente no navegador (zero upload). Use o SHA-256 ou o Código de Sessão para confirmar se veio da Glina.",
  };
}

export async function inspectArtifactBytes(
  bytes: Uint8Array,
  fileName: string,
  mimeType = "",
): Promise<FileForensicResult> {
  const lowerName = fileName.toLowerCase();
  const lowerMime = mimeType.toLowerCase();
  const startsWithPdf = readAscii(bytes, 0, 5) === "%PDF-";
  if (startsWithPdf || lowerName.endsWith(".pdf") || lowerMime.includes("pdf")) {
    return inspectPdfBytes(bytes, fileName);
  }
  if (
    lowerMime.startsWith("audio/") ||
    /\.(mp3|wav|m4a|ogg|aac|flac)$/i.test(lowerName)
  ) {
    return inspectAudioBytes(bytes, fileName);
  }
  const sha256 = await sha256Hex(bytes);
  return {
    fileType: "unknown",
    fileName,
    byteLength: bytes.byteLength,
    sha256,
    container: mimeType || "application/octet-stream",
    metadata: {},
    hasEmbeddedScriptsOrActions: false,
    hasDigitalSignatureStructure: false,
    hasC2paManifest: false,
    signals: [
      {
        id: "generic_sha256",
        severity: "info",
        label: "Hash SHA-256 calculado localmente",
        detail: "Formato fora de PDF/Áudio padrão; apenas a impressão digital SHA-256 foi verificada.",
      },
    ],
    summary: "Hash SHA-256 calculado 100% no navegador sem enviar o arquivo ao servidor.",
  };
}
