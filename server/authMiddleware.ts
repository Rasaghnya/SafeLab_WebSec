import type { NextFunction, Request, Response } from 'express';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import fs from 'node:fs';
import path from 'node:path';

interface FirebaseAppletConfig {
  projectId?: string;
}

function loadProjectId(): string {
  const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
  const raw = fs.readFileSync(configPath, 'utf8');
  const parsed = JSON.parse(raw) as FirebaseAppletConfig;
  if (!parsed.projectId || parsed.projectId === 'remixed-project-id') {
    throw new Error('Firebase projectId is missing or unconfigured in firebase-applet-config.json');
  }
  return parsed.projectId;
}

// Guard initialization so it only happens once per process; no IAM needed for verifyIdToken().
const adminApp = getApps().length
  ? getApp()
  : initializeApp({ projectId: loadProjectId() });

export const adminAuth = getAuth(adminApp);

export interface AuthenticatedRequest extends Request {
  user?: {
    uid: string;
    email: string | null;
    emailVerified: boolean;
  };
}

export async function requireFirebaseAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Please sign in with Google.' });
    return;
  }

  const token = authHeader.slice(7).trim();
  if (!token) {
    res.status(401).json({ error: 'Missing authentication token.' });
    return;
  }

  try {
    // Signature-only verification (needs no IAM, works on Starter Tier projects)
    const decoded = await adminAuth.verifyIdToken(token);
    if (!decoded.email_verified) {
      res.status(403).json({ error: 'Verified email address is required to access SafeLab.' });
      return;
    }
    req.user = {
      uid: decoded.uid,
      email: decoded.email ?? null,
      emailVerified: Boolean(decoded.email_verified),
    };
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired sign-in session. Please sign in again.' });
  }
}
