import express from "express";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { createServer as createViteServer } from "vite";
import dotenv from "dotenv";
import { SYSTEM_RELEASE_VERSION, SYSTEM_SCHEMA_VERSION } from "./src/version";

dotenv.config();

const SERVER_BOOT_TIME = new Date().toISOString();

function getAppVersionToken(): string {
  try {
    const distHtml = path.join(process.cwd(), "dist", "index.html");
    if (fs.existsSync(distHtml)) {
      const stat = fs.statSync(distHtml);
      return `dist-${Math.floor(stat.mtimeMs)}-${stat.size}`;
    }
  } catch {
    // Fallback to boot timestamp
  }
  return `dev-${SERVER_BOOT_TIME}`;
}

const SCRYPT_KEYLEN = 64;

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(":");
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;

  const expectedBuf = Buffer.from(expectedHex, "hex");
  const actualBuf = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json({ limit: "2mb" }));
  app.use(express.urlencoded({ extended: true, limit: "2mb" }));

  // Health Check
  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok", timestamp: new Date().toISOString() });
  });

  // App Version Check (for other computers to detect updates from primary computer)
  app.get("/api/app-version", (_req, res) => {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
    res.json({
      version: getAppVersionToken(),
      releaseVersion: SYSTEM_RELEASE_VERSION,
      schemaVersion: SYSTEM_SCHEMA_VERSION,
      timestamp: new Date().toISOString(),
    });
  });

  // Server-side scrypt password hashing
  app.post("/api/auth/hash-password", (req, res) => {
    const { password } = req.body ?? {};
    if (typeof password !== "string" || password.length < 4 || password.length > 128) {
      return res.status(400).json({
        success: false,
        error: "මුරපදය අක්ෂර 4ත් 128ත් අතර විය යුතුය.",
      });
    }
    const hash = hashPassword(password);
    return res.json({ success: true, hash });
  });

  // Server-side timing-safe scrypt password verification
  app.post("/api/auth/verify-password", (req, res) => {
    const { password, hash } = req.body ?? {};
    if (
      typeof password !== "string" ||
      typeof hash !== "string" ||
      password.length === 0 ||
      password.length > 128 ||
      hash.length > 300
    ) {
      return res.status(400).json({ success: false, valid: false });
    }
    const valid = verifyPassword(password, hash);
    return res.json({ success: true, valid });
  });

  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(
      express.static(distPath, {
        index: false,
        setHeaders: (res, filePath) => {
          if (filePath.endsWith(".html")) {
            res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
            res.setHeader("Pragma", "no-cache");
            res.setHeader("Expires", "0");
          }
        },
      })
    );
    app.get("*", (_req, res) => {
      res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
      res.setHeader("Pragma", "no-cache");
      res.setHeader("Expires", "0");
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Agrarian Development Letter Management Server running on port ${PORT}`);
  });
}

startServer();
