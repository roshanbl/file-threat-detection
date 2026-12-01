import "@testing-library/jest-dom";

// Polyfill WebSocket & crypto.randomUUID in jsdom
class MockWebSocket {
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  close() {}
}

(globalThis as unknown as Record<string, unknown>).WebSocket = MockWebSocket;
(globalThis as unknown as Record<string, unknown>).ResizeObserver = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};
