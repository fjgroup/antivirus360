import crypto from "node:crypto";
import path from "node:path";
import express, { type Request, type Response } from "express";
import { AppState } from "./state.js";

const PORT = Number(process.env.PORT || 3000);
const HOST = "0.0.0.0";

const app = express();
const state = new AppState();

app.set("view engine", "ejs");
app.set("views", path.resolve(process.cwd(), "views"));
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

const ACTION_LABELS: Record<string, string> = {
  none: "ninguna",
  review: "revisar",
  surgical: "quirúrgica",
  restore_cms: "restaurar CMS",
  quarantine: "cuarentena",
};

function resolveRole(req: Request): { isAdmin: boolean; site: string; role: string } {
  const raw =
    (typeof req.query.role === "string" ? req.query.role : undefined) ??
    (typeof req.body?.role === "string" ? req.body.role : undefined) ??
    "admin";
  const sites = state.getSites();
  if (raw !== "admin" && sites.includes(raw)) {
    return { isAdmin: false, site: raw, role: raw };
  }
  return { isAdmin: true, site: "", role: "admin" };
}

function redirectHome(req: Request, res: Response, role: string, hash = ""): void {
  const suffix = role && role !== "admin" ? `?role=${encodeURIComponent(role)}` : "";
  res.redirect(303, `/${suffix}${hash}`);
}

function formatDateTime(input: number | string | null | undefined): string {
  if (input === null || input === undefined || input === "") return "-";
  let date: Date;
  if (typeof input === "number") {
    date = new Date(input * 1000);
  } else {
    const parsed = Date.parse(input);
    if (Number.isNaN(parsed)) return String(input);
    date = new Date(parsed);
  }
  const pad = (n: number) => String(n).padStart(2, "0");
  const d = pad(date.getDate());
  const m = pad(date.getMonth() + 1);
  const y = date.getFullYear();
  const h = pad(date.getHours());
  const min = pad(date.getMinutes());
  return `${d}/${m}/${y} hora: ${h}:${min}`;
}

function severityBadge(severity: string): string {
  switch (severity) {
    case "critical":
      return "danger";
    case "high":
      return "warning";
    case "medium":
      return "info";
    case "low":
      return "secondary";
    default:
      return "light";
  }
}

app.get("/api/health", (_req: Request, res: Response) => {
  res.json({ ok: true, status: "healthy", version: state.getStatus().version });
});

app.get("/api/status", (req: Request, res: Response) => {
  const site = typeof req.query.site === "string" ? req.query.site : undefined;
  res.json({ ok: true, data: state.getStatus(site) });
});

app.get("/", (req: Request, res: Response) => {
  const { isAdmin, site, role } = resolveRole(req);
  const status = state.getStatus(isAdmin ? undefined : site);
  const incidents = state.listIncidents(isAdmin ? undefined : site, 50);
  const vault = state.listVault(isAdmin ? undefined : site);
  const whitelist = isAdmin ? [] : state.listWhitelist(site);
  const learned = isAdmin ? state.listLearnedHashes() : [];
  const learnedHashes = learned.map((h) => h.sha256);
  const notify = isAdmin ? state.getNotifySettings() : { admin_email: "", enabled: false };

  const incidentIdParam = typeof req.query.incident === "string" ? req.query.incident : "";
  const patch = incidentIdParam
    ? state.getVaultDiff(incidentIdParam, isAdmin ? undefined : site)
    : null;

  const verification = isAdmin
    ? state.getVerification({
        from: typeof req.query.from === "string" ? req.query.from : "",
        to: typeof req.query.to === "string" ? req.query.to : "",
        run: typeof req.query.run === "string" ? req.query.run : "",
      })
    : { runs: [], run_id: "", rows: [], from: "", to: "" };

  const flashes = state.consumeFlashes();
  const csrf = crypto.randomBytes(16).toString("hex");

  res.render("index", {
    isAdmin,
    site,
    role,
    sites: state.getSites(),
    status,
    incidents,
    vault,
    whitelist,
    learned,
    learnedHashes,
    notify,
    patch,
    verification,
    flashes,
    csrf,
    actionLabels: ACTION_LABELS,
    formatDateTime,
    severityBadge,
  });
});

app.post("/scan", (req: Request, res: Response) => {
  const { isAdmin, site, role } = resolveRole(req);
  if (isAdmin || !site) {
    state.addFlash("error", "el escaneo requiere una cuenta de sitio");
    return redirectHome(req, res, role);
  }
  const report = state.scanSite(site);
  state.addFlash(
    "info",
    `Escaneo completado: ${report.files_scanned} archivo(s) revisados; A360: ${report.findings_count} detección(es) en ${report.infected_files} archivo(s); ClamAV: ${report.clamav.hits} detección(es).`
  );
  return redirectHome(req, res, role);
});

app.post("/clean", (req: Request, res: Response) => {
  const { isAdmin, site, role } = resolveRole(req);
  const id = Number(req.body?.id ?? 0);
  if (!Number.isInteger(id) || id <= 0) {
    state.addFlash("error", "incidente inválido");
    return redirectHome(req, res, role);
  }
  const result = state.cleanIncident(id, isAdmin ? undefined : site);
  if (result.ok) {
    state.addFlash("info", result.message);
  } else {
    state.addFlash("error", `No se pudo limpiar: ${result.error}`);
  }
  return redirectHome(req, res, role);
});

app.post("/restore", (req: Request, res: Response) => {
  const { isAdmin, site, role } = resolveRole(req);
  const incidentId = String(req.body?.incident_id ?? "");
  if (!incidentId) {
    state.addFlash("error", "falta el identificador del incidente");
    return redirectHome(req, res, role);
  }
  const result = state.restoreVault(incidentId, isAdmin ? undefined : site);
  if (result.ok) {
    state.addFlash("info", `Archivo restaurado desde el Vault: ${result.path}`);
  } else {
    state.addFlash("error", `No se pudo restaurar: ${result.error}`);
  }
  return redirectHome(req, res, role);
});

app.post("/whitelist", (req: Request, res: Response) => {
  const { isAdmin, site, role } = resolveRole(req);
  if (isAdmin || !site) {
    state.addFlash("error", "la lista blanca requiere una cuenta de sitio");
    return redirectHome(req, res, role);
  }
  const id = Number(req.body?.id ?? 0);
  if (!Number.isInteger(id) || id <= 0) {
    state.addFlash("error", "incidente inválido");
    return redirectHome(req, res, role);
  }
  const result = state.addWhitelistFromIncident(id, site);
  if (result.ok) {
    state.addFlash("info", `Añadido a la lista blanca: ${result.entry.path}`);
  } else {
    state.addFlash("error", `No se pudo añadir a la lista blanca: ${result.error}`);
  }
  return redirectHome(req, res, role);
});

app.post("/whitelist-remove", (req: Request, res: Response) => {
  const { isAdmin, site, role } = resolveRole(req);
  if (isAdmin || !site) {
    state.addFlash("error", "la lista blanca requiere una cuenta de sitio");
    return redirectHome(req, res, role);
  }
  const id = Number(req.body?.id ?? 0);
  if (!Number.isInteger(id) || id <= 0) {
    state.addFlash("error", "entrada inválida");
    return redirectHome(req, res, role);
  }
  const result = state.removeWhitelist(id, site);
  if (result.ok) {
    state.addFlash("info", "Entrada de la lista blanca eliminada");
  } else {
    state.addFlash("error", `No se pudo eliminar: ${result.error}`);
  }
  return redirectHome(req, res, role);
});

app.post("/verify", (req: Request, res: Response) => {
  const { isAdmin, role } = resolveRole(req);
  if (!isAdmin) {
    state.addFlash("error", "esta acción requiere una cuenta de administrador");
    return redirectHome(req, res, role);
  }
  const result = state.runComparison();
  state.addFlash(
    "info",
    `Análisis completado: ${result.files} archivo(s); A360 ${result.a360_hits}, ClamAV ${result.clamav_hits} (ambos ${result.both}).`
  );
  return redirectHome(req, res, role);
});

app.post("/learn", (req: Request, res: Response) => {
  const { isAdmin, role } = resolveRole(req);
  if (!isAdmin) {
    state.addFlash("error", "esta acción requiere una cuenta de administrador");
    return redirectHome(req, res, role);
  }
  const targetPath = String(req.body?.path ?? "");
  if (!targetPath) {
    state.addFlash("error", "falta la ruta de la muestra");
    return redirectHome(req, res, role);
  }
  const result = state.learnHash(targetPath);
  if (result.ok) {
    state.addFlash(
      "info",
      `Hash aprendido: Antivirus360 reconocerá ese archivo (${result.entry.sha256.slice(0, 12)}).`
    );
  } else {
    state.addFlash("error", `No se pudo aprender el hash: ${result.error}`);
  }
  return redirectHome(req, res, role);
});

app.post("/unlearn", (req: Request, res: Response) => {
  const { isAdmin, role } = resolveRole(req);
  if (!isAdmin) {
    state.addFlash("error", "esta acción requiere una cuenta de administrador");
    return redirectHome(req, res, role);
  }
  const id = Number(req.body?.id ?? 0);
  if (!Number.isInteger(id) || id <= 0) {
    state.addFlash("error", "entrada inválida");
    return redirectHome(req, res, role);
  }
  const result = state.unlearnHash(id);
  if (result.ok) {
    state.addFlash("info", "Aprendizaje eliminado.");
  } else {
    state.addFlash("error", "No se pudo quitar el aprendizaje: entrada no encontrada");
  }
  return redirectHome(req, res, role);
});

app.post("/notify-settings", (req: Request, res: Response) => {
  const { isAdmin, role } = resolveRole(req);
  if (!isAdmin) {
    state.addFlash("error", "esta acción requiere una cuenta de administrador");
    return redirectHome(req, res, role);
  }
  const email = String(req.body?.admin_email ?? "").trim();
  const enabled = Boolean(req.body?.enabled);
  const result = state.saveNotifySettings(email, enabled);
  if (result.ok) {
    state.addFlash(
      "info",
      `Ajustes de avisos guardados: ${result.config.admin_email || "sin correo"}`
    );
  } else {
    state.addFlash("error", `No se pudieron guardar los avisos: ${result.error}`);
  }
  return redirectHome(req, res, role);
});

app.post("/notify-test", (req: Request, res: Response) => {
  const { isAdmin, role } = resolveRole(req);
  if (!isAdmin) {
    state.addFlash("error", "esta acción requiere una cuenta de administrador");
    return redirectHome(req, res, role);
  }
  const result = state.sendTestNotification();
  if (result.ok) {
    state.addFlash("info", `Correo de prueba enviado por ${result.via}.`);
  } else {
    state.addFlash("error", `No se pudo enviar el correo de prueba: ${result.error}`);
  }
  return redirectHome(req, res, role);
});

app.post("/uninstall", (req: Request, res: Response) => {
  const { isAdmin, role } = resolveRole(req);
  if (!isAdmin) {
    state.addFlash("error", "esta acción requiere una cuenta de administrador");
    return redirectHome(req, res, role);
  }
  if (!req.body?.confirm) {
    state.addFlash("error", "marca la casilla de confirmación para desinstalar");
    return redirectHome(req, res, role);
  }
  state.addFlash(
    "info",
    "Desinstalación simulada en modo entorno web: en un servidor ApisCP real, el panel y el daemon se retirarían en unos segundos conservando el Vault."
  );
  return redirectHome(req, res, role);
});

app.listen(PORT, HOST, () => {
  console.log(`Antivirus360 panel listening on http://${HOST}:${PORT}`);
});
