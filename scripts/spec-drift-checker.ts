import fs from "node:fs";
import path from "node:path";
import type { Express } from "express";
import { createSutApp } from "../sut/server.js";

const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete"]);

export interface SpecDriftOptions {
  app?: Express;
  openapiPath?: string;
  searchDirs?: string[];
  outputPath?: string;
}

export interface SpecDriftReport {
  timestamp: string;
  expressRoutes: string[];
  openApiRoutes: string[];
  undocumentedRoutes: string[];
  staleSpecRoutes: string[];
  untestedRoutes: string[];
  passed: boolean;
}

interface RouterLayerLike {
  route?: {
    path?: string;
    methods?: Record<string, boolean>;
  };
}

export function extractExpressRoutes(app: Express): string[] {
  const router = (app as unknown as { _router?: { stack?: RouterLayerLike[] } })._router;
  const stack = router?.stack ?? [];
  const routes = new Set<string>();

  for (const layer of stack) {
    const routePath = layer.route?.path;
    const methods = layer.route?.methods;
    if (typeof routePath !== "string" || !methods) {
      continue;
    }
    if (routePath === "/openapi.json" || routePath.startsWith("/test/")) {
      continue;
    }
    const normalizedPath = routePath.replace(/:([A-Za-z0-9_]+)/g, "{$1}");
    for (const [method, enabled] of Object.entries(methods)) {
      if (enabled && HTTP_METHODS.has(method.toLowerCase())) {
        routes.add(`${method.toUpperCase()} ${normalizedPath}`);
      }
    }
  }

  return Array.from(routes).sort();
}

export function extractOpenApiRoutes(specPath: string): string[] {
  const raw = JSON.parse(fs.readFileSync(specPath, "utf-8")) as {
    paths?: Record<string, Record<string, unknown>>;
  };
  const routes = new Set<string>();
  for (const [routePath, methods] of Object.entries(raw.paths ?? {})) {
    for (const method of Object.keys(methods ?? {})) {
      if (HTTP_METHODS.has(method.toLowerCase())) {
        routes.add(`${method.toUpperCase()} ${routePath}`);
      }
    }
  }
  return Array.from(routes).sort();
}

function collectTsFiles(dir: string, out: string[]): void {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "dist" || entry.name === ".git") {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectTsFiles(full, out);
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      out.push(full);
    }
  }
}

function routePathToRegex(apiPath: string): RegExp {
  const parts = apiPath.split(/(\{[^}]+\})/g);
  const regexStr = parts
    .map((part) =>
      part.startsWith("{") && part.endsWith("}")
        ? "(?:[^/\\s\"'`?{}]+|\\$\\{[^}]+\\}|\\{[^}]+\\})"
        : part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
    )
    .join("");
  return new RegExp(`${regexStr}(?=["'\`?\\s]|$)`);
}

export function findRouteReferencesInFiles(routes: string[], dirs: string[]): string[] {
  const files: string[] = [];
  for (const d of dirs) {
    collectTsFiles(path.resolve(d), files);
  }
  const contents = files.map((f) => fs.readFileSync(f, "utf-8"));
  const untested: string[] = [];

  for (const route of routes) {
    const spaceIdx = route.indexOf(" ");
    const apiPath = spaceIdx === -1 ? route : route.slice(spaceIdx + 1);
    const regex = routePathToRegex(apiPath);
    if (!contents.some((txt) => regex.test(txt))) {
      untested.push(route);
    }
  }
  return untested.sort();
}

export function checkSpecDrift(options: SpecDriftOptions = {}): SpecDriftReport {
  const app = options.app ?? createSutApp({ enableTestEndpoints: false, loginRateLimit: false });
  const openapiPath =
    options.openapiPath ?? path.resolve(process.cwd(), "sut", "openapi", "full.json");
  const searchDirs = options.searchDirs ?? ["tests", "fixtures", "contracts"];

  const expressRoutes = extractExpressRoutes(app);
  const openApiRoutes = extractOpenApiRoutes(openapiPath);

  const expressSet = new Set(expressRoutes);
  const openApiSet = new Set(openApiRoutes);

  const undocumentedRoutes = expressRoutes.filter((r) => !openApiSet.has(r));
  const staleSpecRoutes = openApiRoutes.filter((r) => !expressSet.has(r));
  const untestedRoutes = findRouteReferencesInFiles(expressRoutes, searchDirs);

  const report: SpecDriftReport = {
    timestamp: new Date().toISOString(),
    expressRoutes,
    openApiRoutes,
    undocumentedRoutes,
    staleSpecRoutes,
    untestedRoutes,
    passed:
      undocumentedRoutes.length === 0 &&
      staleSpecRoutes.length === 0 &&
      untestedRoutes.length === 0,
  };

  if (options.outputPath) {
    const resolvedOut = path.resolve(options.outputPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, JSON.stringify(report, null, 2) + "\n", "utf-8");
  }

  return report;
}
