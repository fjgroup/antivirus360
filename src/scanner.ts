import crypto from "node:crypto";
import path from "node:path";
import type {
  FileKind,
  FileResult,
  Finding,
  Remediation,
  RemovalPlan,
  RemovalRange,
  Severity,
} from "./types.js";

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const REMEDIATION_RANK: Record<Remediation, number> = {
  none: 0,
  review: 1,
  surgical: 2,
  restore_cms: 3,
  quarantine: 4,
};

const MAX_MATCHES_PER_RULE = 5;

export function sha256Hex(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

export function classifyKind(filePath: string, content: string): FileKind {
  const base = path.basename(filePath).toLowerCase();
  const ext = path.extname(filePath).toLowerCase();
  if (base === ".htaccess") return "htaccess";
  if (base === ".user.ini") return "userini";
  if (
    [
      ".php",
      ".php2",
      ".php3",
      ".php4",
      ".php5",
      ".php6",
      ".php7",
      ".php8",
      ".phtml",
      ".pht",
      ".phpt",
      ".phps",
      ".phar",
      ".inc",
      ".module",
      ".suspected",
    ].includes(ext)
  ) {
    return "php";
  }
  if (ext === ".js" || ext === ".mjs") return "js";
  if (ext === ".html" || ext === ".htm") {
    if (/<\?php|<\?=/i.test(content)) return "php_disguised";
    return "html";
  }
  if ([".jpg", ".jpeg", ".png", ".gif", ".txt", ".ico", ".svg"].includes(ext)) {
    if (/<\?php|<\?=/i.test(content)) return "php_disguised";
  }
  return "other";
}

function lineAt(text: string, index: number): number {
  let count = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) count++;
  }
  return count;
}

function snippetAt(text: string, index: number, limit = 160): string {
  const start = text.lastIndexOf("\n", index) + 1;
  let end = text.indexOf("\n", index);
  if (end === -1) end = text.length;
  return text.slice(start, end).trim().replace(/\s+/g, " ").slice(0, limit);
}

export function shannonEntropy(text: string): number {
  const buf = Buffer.from(text, "utf8");
  if (buf.length === 0) return 0;
  const counts = new Map<number, number>();
  for (const byte of buf) {
    counts.set(byte, (counts.get(byte) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / buf.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

interface RegexRule {
  ruleId: string;
  pattern: RegExp;
  title: string;
  severity: Severity;
  remediation: Remediation;
  detail: string;
  source?: "heuristic" | "yara";
}

const SUPERGLOBAL = String.raw`\$_(?:POST|GET|REQUEST|COOKIE|FILES)`;
const DECODER = String.raw`(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode|strrev)`;
const NAME_BOUNDARY = String.raw`(?<![\w$>:])`;
const SINK_CALL =
  `${NAME_BOUNDARY}(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\\s*\\(` +
  `|${NAME_BOUNDARY}(?:include|include_once|require|require_once)\\b`;

const PHP_RULES: RegexRule[] = [
  {
    ruleId: "A360-PHP-EVAL",
    pattern: /\beval\s*\(/gi,
    title: "Uso de eval()",
    severity: "high",
    remediation: "review",
    detail:
      "eval() ejecuta código arbitrario. Si el argumento es constante puede ser legítimo; si viene de entrada externa es un backdoor.",
  },
  {
    ruleId: "A360-PHP-ASSERT",
    pattern: /(?<![>$:\w])assert\s*\(/gi,
    title: "Uso de assert() como ejecutor",
    severity: "low",
    remediation: "review",
    detail: "assert() con una cadena ejecuta código en versiones antiguas de PHP.",
  },
  {
    ruleId: "A360-PHP-CREATE-FUNCTION",
    pattern: /\bcreate_function\s*\(/gi,
    title: "Uso de create_function()",
    severity: "high",
    remediation: "surgical",
    detail: "create_function() crea código ejecutable a partir de una cadena.",
  },
  {
    ruleId: "A360-PHP-VARFUNC-SUPERGLOBAL",
    pattern: new RegExp(`\\$[A-Za-z_]\\w*\\s*\\(\\s*${SUPERGLOBAL}`, "gi"),
    title: "Llamada a función dinámica con superglobal",
    severity: "critical",
    remediation: "surgical",
    detail: "Un atacante controla el nombre de la función que se ejecuta.",
  },
  {
    ruleId: "A360-PHP-EXTRACT",
    pattern: new RegExp(`\\bextract\\s*\\(\\s*${SUPERGLOBAL}`, "gi"),
    title: "extract() sobre entrada del usuario",
    severity: "high",
    remediation: "surgical",
    detail: "extract() importa variables controladas por el atacante al scope local.",
  },
  {
    ruleId: "A360-PHP-INCLUDE-VAR",
    pattern: new RegExp(
      `\\b(?:include|require)(?:_once)?\\s*\\(?\\s*${SUPERGLOBAL}`,
      "gi"
    ),
    title: "include/require de una variable de entrada",
    severity: "critical",
    remediation: "surgical",
    detail: "Permite inclusión remota o local arbitraria de archivos.",
  },
  {
    ruleId: "A360-PHP-INCLUDE-HEX",
    pattern: /\b(?:include|require)(?:_once)?\s*\(?\s*['"]\\(?:x[0-9a-f]{2}|[0-7]{3})/gi,
    title: "include con ruta ofuscada en hexadecimal/octal",
    severity: "high",
    remediation: "surgical",
    detail: "Patrón típico de inyección en la cabecera de wp-config.php o index.php.",
  },
  {
    ruleId: "A360-PHP-FILE-WRITE",
    pattern: new RegExp(
      `\\b(?:file_put_contents|fwrite|fputs)\\s*\\([^;]{0,200}${SUPERGLOBAL}`,
      "gis"
    ),
    title: "Escritura de archivos con datos del usuario",
    severity: "high",
    remediation: "surgical",
    detail: "Puede escribir un webshell en el webroot.",
  },
  {
    ruleId: "A360-PHP-SHELL-SUPERGLOBAL",
    pattern: new RegExp(
      `\\b(?:system|exec|shell_exec|passthru|popen|proc_open)\\s*\\([^;]{0,200}${SUPERGLOBAL}`,
      "gis"
    ),
    title: "Ejecución de comandos con entrada del usuario",
    severity: "critical",
    remediation: "surgical",
    detail: "Ejecución de comandos del sistema controlada por el atacante.",
  },
  {
    ruleId: "A360-PHP-ERROR-REPORTING",
    pattern: /error_reporting\s*\(\s*0\s*\)/gi,
    title: "Supresión de errores",
    severity: "low",
    remediation: "review",
    detail: "Común en malware para ocultar fallos, pero también en código legítimo.",
  },
  {
    ruleId: "A360_PHP_Static_Command_Execution",
    pattern: /(?:system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*['"](?:id|whoami|uname|wget|curl|chmod|chown|rm|cat|nc|bash|sh|powershell)(?:\s|['"])/gi,
    title: "OS command execution with a hardcoded shell command",
    severity: "high",
    remediation: "review",
    detail: "Comandos típicos de reconocimiento o exfiltración en una webshell.",
    source: "yara",
  },
  {
    ruleId: "A360-PHP-CALLBACK-RCE",
    pattern: new RegExp(
      `\\b(?:array_map|array_filter|array_walk|usort|uasort|uksort|call_user_func|call_user_func_array|register_shutdown_function)\\s*\\([^;]{0,200}${SUPERGLOBAL}`,
      "gis"
    ),
    title: "Ejecución por callback con entrada del usuario",
    severity: "critical",
    remediation: "surgical",
    detail: "Técnica habitual para evadir filtros de eval()/system() mediante callbacks.",
  },
  {
    ruleId: "A360-PHP-INPUT-STREAM-EVAL",
    pattern: /\b(?:eval|assert|include|require)(?:_once)?\s*\(?[^;]{0,160}php:\/\/input/gis,
    title: "Ejecución o inclusión directa desde php://input",
    severity: "critical",
    remediation: "surgical",
    detail: "Ejecuta el cuerpo bruto de la petición HTTP sin dejar rastro en $_POST.",
  },
  {
    ruleId: "A360-PHP-PHAR-UNSERIALIZE",
    pattern: /phar:\/\/[^;]{0,200}(?:file_exists|is_file|fopen|file_get_contents|unlink|unserialize)/gis,
    title: "Posible deserialización PHAR",
    severity: "high",
    remediation: "review",
    detail: "El wrapper phar:// dispara deserialización de metadatos en operaciones de archivo.",
  },
  {
    ruleId: "A360-PHP-MAILER-SPAM",
    pattern: new RegExp(
      `\\b(?:mb_send_mail|mail)\\s*\\([^;]{0,200}${SUPERGLOBAL}`,
      "gis"
    ),
    title: "Envío de correo masivo desde entrada HTTP",
    severity: "high",
    remediation: "review",
    detail: "Patrón típico de mailers de spam subidos en sitios comprometidos.",
  },
];

const COMBO_DECODER_SINK = new RegExp(
  `${NAME_BOUNDARY}(?:eval|assert|create_function)\\s*\\([^;]{0,250}${DECODER}` +
    `|${DECODER}[^;]{0,250}${NAME_BOUNDARY}(?:eval|assert|create_function)\\s*\\(`,
  "gi"
);

const COMBO_SUPERGLOBAL_SINK = new RegExp(
  `${SUPERGLOBAL}[^;]{0,200}(?:${SINK_CALL})|(?:${SINK_CALL})[^;]{0,200}${SUPERGLOBAL}`,
  "gi"
);

const PREG_REPLACE = /preg_replace\s*\(\s*(['"])((?:\\.|(?!\1).){0,2000})\1([a-zA-Z]*)/gis;
const CHR_CHAIN = /(?:chr\s*\([^)]*\)\s*\.\s*){5,}/gi;
const WP_ADMIN_CREATE = /wp_insert_user.{0,600}administrator/is;

function hasEvalModifier(pattern: string): boolean {
  if (!pattern) return false;
  const opening = pattern[0];
  if (/[a-zA-Z0-9\\]/.test(opening)) return false;
  const pairs: Record<string, string> = { "(": ")", "[": "]", "{": "}", "<": ">" };
  const closing = pairs[opening] ?? opening;
  const last = pattern.lastIndexOf(closing);
  if (last <= 0) return false;
  return pattern.slice(last + 1).toLowerCase().includes("e");
}

function redirectFindings(text: string, kind: FileKind): Finding[] {
  const findings: Finding[] = [];
  if (kind === "php" || kind === "php_disguised") {
    const phpRedir: Array<[string, RegExp, string, Severity, Remediation]> = [
      [
        "A360-REDIR-PHP-OBFUSCATED",
        /header\s*\(\s*['"]\s*Location\s*:?[^;]{0,200}(?:base64_decode|str_rot13|gzinflate|chr\s*\()/is,
        "Redirección PHP con destino ofuscado",
        "critical",
        "surgical",
      ],
      [
        "A360-REDIR-PHP-CONDITIONAL",
        /\$_SERVER\s*\[\s*['"](?:REMOTE_ADDR|HTTP_USER_AGENT|HTTP_REFERER|HTTP_ACCEPT_LANGUAGE|GEOIP_[A-Z_]+|CF_IPCOUNTRY)['"]\s*\].{0,400}?header\s*\(\s*['"]\s*Location|header\s*\(\s*['"]\s*Location.{0,400}?\$_SERVER\s*\[\s*['"](?:REMOTE_ADDR|HTTP_USER_AGENT|HTTP_REFERER|HTTP_ACCEPT_LANGUAGE|GEOIP_[A-Z_]+|CF_IPCOUNTRY)['"]\s*\]/is,
        "Redirección PHP condicionada por IP, país o user-agent",
        "high",
        "surgical",
      ],
      [
        "A360-REDIR-PHP-IP",
        /header\s*\(\s*['"]\s*Location\s*:\s*https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i,
        "Redirección PHP hacia una IP",
        "high",
        "review",
      ],
      [
        "A360-REDIR-PHP-LOCATION",
        /header\s*\(\s*['"]\s*Location\s*:\s*https?:\/\//i,
        "Redirección PHP a un dominio externo",
        "medium",
        "review",
      ],
    ];
    for (const [ruleId, pattern, title, severity, remediation] of phpRedir) {
      const m = pattern.exec(text);
      if (m) {
        findings.push({
          rule_id: ruleId,
          title,
          severity,
          remediation,
          line: lineAt(text, m.index),
          snippet: snippetAt(text, m.index),
          detail: "Redirección automática: verificar destino y si depende de IP, país o user-agent.",
          source: "heuristic",
        });
      }
    }
  } else if (kind === "js" || kind === "html") {
    const jsRedir: Array<[string, RegExp, string, Severity, Remediation]> = [
      [
        "A360-REDIR-JS-OBFUSCATED",
        /(?<![\w$])location(?:\.href)?\s*(?:=|\.replace\s*\()\s*[^;\n]{0,160}(?:atob|unescape|fromCharCode)/i,
        "Redirección JS con destino ofuscado",
        "critical",
        "review",
      ],
      [
        "A360-REDIR-JS-CONDITIONAL",
        /(?:navigator\.(?:userAgent|language|platform)|document\.referrer|screen\.(?:width|height)|resolvedOptions\(\)\.timeZone).{0,300}?(?<![\w$])location(?:\.href)?\s*(?:=|\.replace\s*\()|(?<![\w$])location(?:\.href)?\s*(?:=|\.replace\s*\()\s*.{0,300}?(?:navigator\.(?:userAgent|language)|document\.referrer)/is,
        "Redirección JS condicionada por navegador, idioma o referencia",
        "high",
        "review",
      ],
      [
        "A360-REDIR-JS-LOCATION",
        /(?<![\w$])(?:window\.|document\.)?location(?:\.href)?\s*=\s*['"]https?:\/\//i,
        "Redirección JS a un dominio externo",
        "medium",
        "review",
      ],
    ];
    for (const [ruleId, pattern, title, severity, remediation] of jsRedir) {
      const m = pattern.exec(text);
      if (m) {
        findings.push({
          rule_id: ruleId,
          title,
          severity,
          remediation,
          line: lineAt(text, m.index),
          snippet: snippetAt(text, m.index),
          detail: "Redirección automática: verificar destino.",
          source: "heuristic",
        });
      }
    }
  }
  if (kind === "html") {
    const meta = /<meta[^>]+http-equiv\s*=\s*['"]?refresh[^>]*url\s*=\s*['"]?https?:\/\//i.exec(text);
    if (meta) {
      findings.push({
        rule_id: "A360-REDIR-META-REFRESH",
        title: "meta refresh a un dominio externo",
        severity: "medium",
        remediation: "review",
        line: lineAt(text, meta.index),
        snippet: snippetAt(text, meta.index),
        detail: "",
        source: "heuristic",
      });
    }
  }
  return findings;
}

function scanPhpText(text: string): Finding[] {
  const findings: Finding[] = [];
  for (const rule of PHP_RULES) {
    rule.pattern.lastIndex = 0;
    let count = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.pattern.exec(text)) !== null) {
      if (count >= MAX_MATCHES_PER_RULE) break;
      count++;
      findings.push({
        rule_id: rule.ruleId,
        title: rule.title,
        severity: rule.severity,
        remediation: rule.remediation,
        line: lineAt(text, m.index),
        snippet: snippetAt(text, m.index),
        detail: rule.detail,
        source: rule.source ?? "heuristic",
      });
    }
  }

  COMBO_DECODER_SINK.lastIndex = 0;
  const comboDec = COMBO_DECODER_SINK.exec(text);
  if (comboDec) {
    findings.push({
      rule_id: "A360-PHP-DECODER-SINK",
      title: "Decodificación seguida de ejecución",
      severity: "critical",
      remediation: "surgical",
      line: lineAt(text, comboDec.index),
      snippet: snippetAt(text, comboDec.index),
      detail: "Combina decodificación (base64, gzip, rot13...) con eval/include/ejecución.",
      source: "heuristic",
    });
  }

  COMBO_SUPERGLOBAL_SINK.lastIndex = 0;
  const comboSup = COMBO_SUPERGLOBAL_SINK.exec(text);
  if (comboSup) {
    findings.push({
      rule_id: "A360-PHP-INPUT-TO-SINK",
      title: "Entrada del usuario conectada a un sink peligroso",
      severity: "critical",
      remediation: "surgical",
      line: lineAt(text, comboSup.index),
      snippet: snippetAt(text, comboSup.index),
      detail: "Un superglobal llega en pocas líneas a eval/include/ejecución de comandos.",
      source: "heuristic",
    });
  }

  CHR_CHAIN.lastIndex = 0;
  const chrMatch = CHR_CHAIN.exec(text);
  if (chrMatch) {
    findings.push({
      rule_id: "A360-PHP-CHR-CHAIN",
      title: "Cadena construida con chr()",
      severity: "low",
      remediation: "review",
      line: lineAt(text, chrMatch.index),
      snippet: snippetAt(text, chrMatch.index),
      detail: "Ofuscación típica para esconder nombres de funciones o rutas.",
      source: "heuristic",
    });
  }

  const wpAdmin = WP_ADMIN_CREATE.exec(text);
  if (wpAdmin) {
    findings.push({
      rule_id: "A360-PHP-WP-ADMIN-CREATE",
      title: "Creación de usuario administrador de WordPress",
      severity: "high",
      remediation: "review",
      line: lineAt(text, wpAdmin.index),
      snippet: snippetAt(text, wpAdmin.index),
      detail: "Puede ser un plugin legítimo; requiere revisión del cliente.",
      source: "heuristic",
    });
  }

  PREG_REPLACE.lastIndex = 0;
  let pregMatch: RegExpExecArray | null;
  while ((pregMatch = PREG_REPLACE.exec(text)) !== null) {
    if (hasEvalModifier(pregMatch[2])) {
      findings.push({
        rule_id: "A360-PHP-PREG-REPLACE-E",
        title: "preg_replace con modificador /e",
        severity: "high",
        remediation: "surgical",
        line: lineAt(text, pregMatch.index),
        snippet: snippetAt(text, pregMatch.index),
        detail: "El modificador /e evalúa el reemplazo como código PHP.",
        source: "heuristic",
      });
      break;
    }
  }

  // Known webshell markers (YARA)
  const markers = ["FilesMan", "WSOsetcookie", "b374k", "Alfa Team"].filter((m) =>
    text.includes(m)
  );
  if (markers.length >= 2) {
    findings.push({
      rule_id: "A360_PHP_Known_Webshell_Markers",
      title: "Known webshell family markers",
      severity: "critical",
      remediation: "quarantine",
      line: 1,
      snippet: markers.join(", "),
      detail: "Marcadores conocidos de familias de webshell.",
      source: "yara",
    });
  }

  findings.push(...redirectFindings(text, "php"));

  // High entropy blobs
  const entropyRe = /[A-Za-z0-9+/=]{200,}/g;
  const seenEntropyLines = new Set<number>();
  let eMatch: RegExpExecArray | null;
  while ((eMatch = entropyRe.exec(text)) !== null) {
    if (seenEntropyLines.size >= MAX_MATCHES_PER_RULE) break;
    const blob = eMatch[0];
    const ent = shannonEntropy(blob);
    if (ent <= 5.2) continue;
    const line = lineAt(text, eMatch.index);
    if (seenEntropyLines.has(line)) continue;
    seenEntropyLines.add(line);
    findings.push({
      rule_id: "A360-PHP-HIGH-ENTROPY",
      title: "Cadena larga de alta entropía (posible payload codificado)",
      severity: ent >= 6.0 && blob.length >= 1000 ? "high" : "medium",
      remediation: "review",
      line,
      snippet: blob.slice(0, 80) + "...",
      detail: `longitud=${blob.length}, entropía=${ent.toFixed(2)}`,
      source: "heuristic",
    });
  }

  // Long lines
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    if (lineText.length > 50_000) {
      findings.push({
        rule_id: "A360-PHP-VERY-LONG-LINE",
        title: "Línea extremadamente larga",
        severity: "low",
        remediation: "review",
        line: i + 1,
        snippet: lineText.slice(0, 80) + "...",
        detail: `${lineText.length} caracteres en una sola línea.`,
        source: "heuristic",
      });
      break;
    }
    if (lineText.length > 10_000) {
      findings.push({
        rule_id: "A360-PHP-LONG-LINE",
        title: "Línea muy larga",
        severity: "low",
        remediation: "review",
        line: i + 1,
        snippet: lineText.slice(0, 80) + "...",
        detail: `${lineText.length} caracteres en una sola línea.`,
        source: "heuristic",
      });
      break;
    }
  }

  // Hex escapes density
  const hexMatches = text.match(/\\x[0-9a-fA-F]{2}/g);
  if (hexMatches && hexMatches.length >= 40) {
    const firstIdx = text.search(/\\x[0-9a-fA-F]{2}/);
    findings.push({
      rule_id: "A360-PHP-HEX-ESCAPES",
      title: "Alta densidad de escapes hexadecimales",
      severity: "low",
      remediation: "review",
      line: lineAt(text, firstIdx),
      snippet: snippetAt(text, firstIdx),
      detail: `${hexMatches.length} secuencias \\xNN: ofuscación de cadenas o rutas.`,
      source: "heuristic",
    });
  }

  return findings;
}

function scanHtaccessText(text: string): Finding[] {
  const findings: Finding[] = [];
  const rules: RegexRule[] = [
    {
      ruleId: "A360-HTACCESS-AUTOPREPEND",
      pattern: /^\s*(?:php_value\s+)?auto_(?:prepend|append)_file\s+\S+/gim,
      title: "auto_prepend_file/auto_append_file en .htaccess",
      severity: "high",
      remediation: "surgical",
      detail: "",
    },
    {
      ruleId: "A360-HTACCESS-ADDTYPE-PHP",
      pattern: /AddType\s+application\/x-httpd-php/gi,
      title: "Ejecución PHP forzada por AddType",
      severity: "high",
      remediation: "surgical",
      detail: "",
    },
    {
      ruleId: "A360-HTACCESS-PHP-VALUE",
      pattern: /php_value\s+(?:include_path|open_basedir|allow_url_include)\s+/gi,
      title: "php_value sensible en .htaccess",
      severity: "high",
      remediation: "surgical",
      detail: "",
    },
    {
      ruleId: "A360-HTACCESS-REWRITE-EXTERNAL",
      pattern: /RewriteRule\s+.*https?:\/\//gi,
      title: "Redirección a dominio externo",
      severity: "medium",
      remediation: "review",
      detail: "",
    },
    {
      ruleId: "A360-HTACCESS-FILESMATCH-PHP",
      pattern: /<FilesMatch[^>]*\.(?:php|phtml)/gi,
      title: "FilesMatch sobre archivos PHP",
      severity: "medium",
      remediation: "review",
      detail: "",
    },
  ];
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    let count = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.pattern.exec(text)) !== null) {
      if (count >= MAX_MATCHES_PER_RULE) break;
      count++;
      findings.push({
        rule_id: rule.ruleId,
        title: rule.title,
        severity: rule.severity,
        remediation: rule.remediation,
        line: lineAt(text, m.index),
        snippet: snippetAt(text, m.index),
        detail: rule.detail,
        source: "heuristic",
      });
    }
  }
  const cond =
    /RewriteCond[^\n]*(?:HTTP_USER_AGENT|REMOTE_ADDR|HTTP_REFERER|HTTP_ACCEPT_LANGUAGE|GEOIP|CF_IPCOUNTRY|HTTP_HOST)[^\n]*\n\s*RewriteRule[^\n]*https?:\/\//i.exec(
      text
    );
  if (cond) {
    findings.push({
      rule_id: "A360-HTACCESS-CONDITIONAL-REWRITE",
      title: "Redirección condicional a un dominio externo",
      severity: "high",
      remediation: "surgical",
      line: lineAt(text, cond.index),
      snippet: snippetAt(text, cond.index),
      detail: "RewriteCond por IP/país/user-agent seguido de RewriteRule externo.",
      source: "heuristic",
    });
  }
  return findings;
}

function scanJsText(text: string): Finding[] {
  const findings: Finding[] = [];
  const rules: RegexRule[] = [
    {
      ruleId: "A360-JS-PACKED-EVAL",
      pattern: /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k/gi,
      title: "JavaScript empaquetado con eval (packer)",
      severity: "high",
      remediation: "review",
      detail: "",
    },
    {
      ruleId: "A360-JS-EVAL-ATOB",
      pattern: /eval\s*\(\s*(?:window\.)?atob\s*\(/gi,
      title: "eval(atob(...))",
      severity: "critical",
      remediation: "review",
      detail: "",
    },
    {
      ruleId: "A360-JS-FROMCHARCODE",
      pattern: /String\.fromCharCode\s*\((?:\s*0x?[0-9a-f]+\s*,){20,}/gi,
      title: "Cadena larga con String.fromCharCode",
      severity: "high",
      remediation: "review",
      detail: "",
    },
    {
      ruleId: "A360-JS-ATOB-LONG",
      pattern: /atob\s*\(\s*['"][A-Za-z0-9+/=]{200,}/gi,
      title: "atob() sobre una cadena larga",
      severity: "high",
      remediation: "review",
      detail: "",
    },
    {
      ruleId: "A360-JS-DOCUMENT-WRITE-UNESCAPE",
      pattern: /document\.write\s*\(\s*unescape\s*\(/gi,
      title: "document.write(unescape(...))",
      severity: "high",
      remediation: "review",
      detail: "",
    },
    {
      ruleId: "A360-JS-NEW-FUNCTION",
      pattern: /\bnew\s+Function\s*\(/gi,
      title: "Constructor new Function()",
      severity: "low",
      remediation: "review",
      detail: "",
    },
  ];
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    let count = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.pattern.exec(text)) !== null) {
      if (count >= MAX_MATCHES_PER_RULE) break;
      count++;
      findings.push({
        rule_id: rule.ruleId,
        title: rule.title,
        severity: rule.severity,
        remediation: rule.remediation,
        line: lineAt(text, m.index),
        snippet: snippetAt(text, m.index),
        detail: rule.detail,
        source: "heuristic",
      });
    }
  }

  // YARA JS miner & skimmer
  if (
    /CoinHive|webminepool|crypto-loot/i.test(text) ||
    (/cryptonight/i.test(text) && /new\s+Worker/i.test(text))
  ) {
    findings.push({
      rule_id: "A360_JS_Crypto_Miner",
      title: "Browser cryptominer indicators",
      severity: "high",
      remediation: "review",
      line: 1,
      snippet: snippetAt(text, 0),
      detail: "Indicadores de criptominería en navegador.",
      source: "yara",
    });
  }
  if (
    /(?:new\s+Image\s*\(\s*\)\.src\s*=|navigator\.sendBeacon\s*\(|fetch\s*\(|XMLHttpRequest)/i.test(text) &&
    /(?:card_number|cc_number|ccnum|cvc|cvv|exp_year|billing_card)/i.test(text)
  ) {
    findings.push({
      rule_id: "A360_JS_Crypto_Skimmer",
      title: "Card skimmer indicators",
      severity: "critical",
      remediation: "review",
      line: 1,
      snippet: snippetAt(text, 0),
      detail: "Exfiltración de datos de tarjeta.",
      source: "yara",
    });
  }

  findings.push(...redirectFindings(text, "js"));
  return findings;
}

function scanHtmlText(text: string): Finding[] {
  const findings = scanJsText(text);
  const iframe = /<iframe[^>]*(?:width\s*=\s*['"]?0|height\s*=\s*['"]?0|display\s*:\s*none)[^>]*>/i.exec(
    text
  );
  if (iframe) {
    findings.push({
      rule_id: "A360-HTML-HIDDEN-IFRAME",
      title: "iframe oculto",
      severity: "medium",
      remediation: "review",
      line: lineAt(text, iframe.index),
      snippet: snippetAt(text, iframe.index),
      detail: "",
      source: "heuristic",
    });
  }
  const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  let sm: RegExpExecArray | null;
  while ((sm = scriptRe.exec(text)) !== null) {
    if (/eval\s*\(|fromCharCode|atob\s*\(/i.test(sm[1])) {
      findings.push({
        rule_id: "A360-HTML-SUSPICIOUS-SCRIPT",
        title: "Script inline con ejecución dinámica",
        severity: "high",
        remediation: "review",
        line: lineAt(text, sm.index),
        snippet: snippetAt(text, sm.index),
        detail: "",
        source: "heuristic",
      });
      break;
    }
  }
  findings.push(...redirectFindings(text, "html"));
  return findings;
}

function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = `${f.rule_id}:${f.line ?? "null"}:${f.source}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

function wouldEmptyPhp(code: string): boolean {
  const stripped = code
    .replace(/<\?php|<\?=|\?>/gi, "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/[^\n]*/g, "");
  return stripped.trim() === "";
}

function phpSyntaxBalanced(code: string): boolean {
  let parens = 0;
  let braces = 0;
  let brackets = 0;
  for (const ch of code) {
    if (ch === "(") parens++;
    else if (ch === ")") parens--;
    else if (ch === "{") braces++;
    else if (ch === "}") braces--;
    else if (ch === "[") brackets++;
    else if (ch === "]") brackets--;
    if (parens < 0 || braces < 0 || brackets < 0) return false;
  }
  return parens === 0 && braces === 0 && brackets === 0;
}

export function planSurgicalRemoval(text: string, kind: FileKind): RemovalPlan | null {
  if (kind !== "php" && kind !== "htaccess") {
    return null;
  }

  const surgicalPatterns: Array<{
    regex: RegExp;
    ruleId: string;
    confidence: "medium" | "high";
  }> =
    kind === "php"
      ? [
          {
            regex: /^[ \t]*@?(?:include|require)(?:_once)?\s*\(?\s*['"]\\(?:x[0-9a-f]{2}|[0-7]{3})[^;\n]*;[ \t]*\r?\n?/gim,
            ruleId: "A360-AST-INCLUDE",
            confidence: "high",
          },
          {
            regex: new RegExp(
              `^[ \\t]*@?(?:include|require)(?:_once)?\\s*\\(?\\s*${SUPERGLOBAL}[^;\\n]*;[ \\t]*\\r?\\n?`,
              "gim"
            ),
            ruleId: "A360-AST-INCLUDE",
            confidence: "high",
          },
          {
            regex: new RegExp(
              `^[ \\t]*@?eval\\s*\\([^;\\n]*(?:${SUPERGLOBAL}|${DECODER})[^;\\n]*;[ \\t]*\\r?\\n?`,
              "gim"
            ),
            ruleId: "A360-AST-EVAL",
            confidence: "high",
          },
          {
            regex: new RegExp(
              `^[ \\t]*@?(?:system|exec|shell_exec|passthru|popen|proc_open)\\s*\\([^;\\n]*${SUPERGLOBAL}[^;\\n]*;[ \\t]*\\r?\\n?`,
              "gim"
            ),
            ruleId: "A360-AST-SHELL",
            confidence: "high",
          },
          {
            regex: /^[ \t]*@?create_function\s*\([^;\n]*;[ \t]*\r?\n?/gim,
            ruleId: "A360-AST-CREATE-FUNCTION",
            confidence: "high",
          },
          {
            regex: new RegExp(
              `^[ \\t]*@?extract\\s*\\(\\s*${SUPERGLOBAL}[^;\\n]*;[ \\t]*\\r?\\n?`,
              "gim"
            ),
            ruleId: "A360-AST-EXTRACT",
            confidence: "high",
          },
          {
            regex: /^[ \t]*@?preg_replace\s*\(\s*['"][^'"\n]*\/e[a-z]*['"][^;\n]*;[ \t]*\r?\n?/gim,
            ruleId: "A360-AST-PREG-E",
            confidence: "high",
          },
        ]
      : [
          {
            regex: /^[ \t]*(?:php_value\s+)?auto_(?:prepend|append)_file\s+\S+[ \t]*\r?\n?/gim,
            ruleId: "A360-HTACCESS-AUTOPREPEND",
            confidence: "high",
          },
          {
            regex: /^[ \t]*AddType\s+application\/x-httpd-php[^\n]*\r?\n?/gim,
            ruleId: "A360-HTACCESS-ADDTYPE-PHP",
            confidence: "high",
          },
        ];

  const ranges: RemovalRange[] = [];
  for (const spec of surgicalPatterns) {
    spec.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = spec.regex.exec(text)) !== null) {
      const start = m.index;
      const end = m.index + m[0].length - 1;
      if (end < start) continue;
      ranges.push({
        start,
        end,
        start_line: lineAt(text, start),
        end_line: lineAt(text, end),
        rule_ids: [spec.ruleId],
        confidence: spec.confidence,
        removed_bytes: end - start + 1,
        preview: m[0].trim().slice(0, 240),
      });
    }
  }

  if (ranges.length === 0) return null;

  ranges.sort((a, b) => a.start - b.start);
  const merged: RemovalRange[] = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && r.start <= last.end + 1) {
      last.end = Math.max(last.end, r.end);
      last.end_line = lineAt(text, last.end);
      last.rule_ids = Array.from(new Set([...last.rule_ids, ...r.rule_ids]));
      last.removed_bytes = last.end - last.start + 1;
      last.preview = text.slice(last.start, last.end + 1).trim().slice(0, 240);
    } else {
      merged.push({ ...r });
    }
  }

  const proposed = applyRanges(text, merged);
  const lintOk = kind === "php" ? phpSyntaxBalanced(proposed) : true;
  const wouldEmpty = kind === "php" ? wouldEmptyPhp(proposed) : proposed.trim() === "";
  const removedBytes = merged.reduce((acc, r) => acc + r.removed_bytes, 0);

  return {
    ranges: merged,
    lint_ok: lintOk,
    lint_output: lintOk ? "No syntax errors detected" : "Syntax error detected",
    would_empty: wouldEmpty,
    confidence: "high",
    removed_bytes: removedBytes,
  };
}

export function applyRanges(text: string, ranges: RemovalRange[]): string {
  let out = text;
  const sorted = [...ranges].sort((a, b) => b.start - a.start);
  for (const r of sorted) {
    out = out.slice(0, r.start) + out.slice(r.end + 1);
  }
  return out;
}

export function scanVirtualContent(
  filePath: string,
  logicalPath: string,
  content: string,
  hashBlacklist: Set<string> = new Set()
): FileResult {
  const kind = classifyKind(filePath, content);
  const digest = sha256Hex(content);
  const findings: Finding[] = [];

  if (hashBlacklist.has(digest)) {
    findings.push({
      rule_id: "A360-HASH-BLACKLIST",
      title: "Hash conocido como malicioso",
      severity: "critical",
      remediation: "review",
      line: null,
      snippet: "",
      detail: "Marcado desde el panel (Aprender) tras revisión manual.",
      source: "learning",
    });
  }

  if (kind === "php") {
    findings.push(...scanPhpText(content));
  } else if (kind === "htaccess" || kind === "userini") {
    findings.push(...scanHtaccessText(content));
  } else if (kind === "js") {
    findings.push(...scanJsText(content));
  } else if (kind === "html") {
    findings.push(...scanHtmlText(content));
  } else if (kind === "php_disguised") {
    findings.push({
      rule_id: "A360-PHP-DISGUISED",
      title: "Código PHP dentro de un archivo no PHP",
      severity: "high",
      remediation: "quarantine",
      line: 1,
      snippet: snippetAt(content, 0),
      detail: "Un archivo de imagen/texto que contiene <?php suele ser un webshell camuflado.",
      source: "heuristic",
    });
    findings.push(...scanPhpText(content));
  }

  const removal = planSurgicalRemoval(content, kind);
  const deduped = dedupeFindings(findings);

  let action: Remediation = "none";
  for (const f of deduped) {
    if (REMEDIATION_RANK[f.remediation] > REMEDIATION_RANK[action]) {
      action = f.remediation;
    }
  }
  if (kind === "php_disguised") {
    action = "quarantine";
  } else if (removal && removal.ranges.length > 0 && removal.lint_ok) {
    if (removal.would_empty && removal.confidence === "high") {
      action = "quarantine";
    } else if (REMEDIATION_RANK["surgical"] > REMEDIATION_RANK[action]) {
      action = "surgical";
    }
  }

  let maxSev: Severity = "info";
  for (const f of deduped) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[maxSev]) {
      maxSev = f.severity;
    }
  }

  return {
    path: filePath,
    logical_path: logicalPath,
    size: Buffer.byteLength(content, "utf8"),
    sha256: digest,
    kind,
    findings: deduped,
    ast: removal ? { findings: [], removal } : null,
    recommended_action: action,
    max_severity: maxSev,
    error: null,
  };
}
