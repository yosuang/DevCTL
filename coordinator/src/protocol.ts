import vocabulary from "../../internal/pair/protocol/v1.json";

export const protocol = vocabulary;

export type SessionState = (typeof protocol.session_states)[number];
export type ServerError = (typeof protocol.errors.server)[number];
export type SignatureName = keyof typeof protocol.signatures;

type Assert<T extends true> = T;
export type TerminalStatesFit = Assert<
  (typeof protocol.terminal_states)[number] extends SessionState ? true : false
>;

const statusCodes: Record<ServerError, number> = protocol.error_status;

export function errorStatus(error: ServerError): number {
  return statusCodes[error];
}

export function isServerError(value: string): value is ServerError {
  return (protocol.errors.server as readonly string[]).includes(value);
}

export function isTerminal(state: string): boolean {
  return (protocol.terminal_states as readonly string[]).includes(state);
}
