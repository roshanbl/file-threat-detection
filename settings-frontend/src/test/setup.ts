import "@testing-library/jest-dom";

class MockWebSocket {
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  close() {}
}

(globalThis as unknown as Record<string, unknown>).WebSocket = MockWebSocket;
