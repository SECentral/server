import { apiFetch, ApiError } from "./client";
import type * as Types from "./generated/types.gen";

export type Session = Types.Session;

export function getSession(): Promise<Session> {
  return apiFetch<Session>("/api/v1/sessions");
}

export async function createSession(username: string, password: string): Promise<Session> {
  try {
    await getSession();
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 401) throw error;
  }
  return apiFetch<Session>("/api/v1/sessions", { method: "POST", body: { username, password } });
}

export function deleteSession(): Promise<void> {
  return apiFetch<void>("/api/v1/sessions", { method: "DELETE" });
}
