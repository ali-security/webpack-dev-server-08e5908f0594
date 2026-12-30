"use strict";

const webpack = require("webpack");
const Server = require("../../lib/Server");
const config = require("../fixtures/simple-config/webpack.config");

async function createServer(options) {
  const server = new Server(options, webpack(config));

  await server.normalizeOptions();

  return server;
}

const host = { host: "localhost:8080" };

describe("allowed origins", () => {
  it("allows the page's own hostname, on any port and loopback alias", async () => {
    const server = await createServer({});

    expect(server.options.allowedHosts).toBe("auto");

    for (const origin of [
      "http://localhost:8080",
      "http://localhost:3000",
      "http://127.0.0.1:8080",
      "http://[::1]:8080",
      "file:///tmp/index.html",
      "chrome-extension://abcdef",
    ]) {
      expect(server.isOriginAllowed({ ...host, origin })).toBe(true);
    }

    for (const origin of ["http://evil.example.com", "null", undefined]) {
      expect(server.isOriginAllowed({ ...host, origin })).toBe(false);
    }
  });

  it("does not let a page served from an IP address in", async () => {
    const server = await createServer({});

    // A page on any IP address, which every origin used to be let in by,
    // reaching this server by its name or by a loopback address.
    for (const headers of [
      { host: "localhost:8080", origin: "http://192.168.1.1" },
      { host: "localhost:8080", origin: "http://203.0.113.7:8080" },
      { host: "localhost:8080", origin: "http://[2001:db8::1]:8080" },
      { host: "127.0.0.1:8080", origin: "http://10.0.0.1:3000" },
      { host: "[::1]:8080", origin: "http://192.168.0.10" },
    ]) {
      expect(server.checkHeader(headers, "host")).toBe(true);
      expect(server.isOriginAllowed(headers)).toBe(false);
    }

    // The page this server serves at that address is still let in.
    expect(
      server.isOriginAllowed({
        host: "192.168.1.1:8080",
        origin: "http://192.168.1.1:8080",
      })
    ).toBe(true);
  });

  it('still lets every origin through with `allowedHosts: "all"`', async () => {
    const server = await createServer({ allowedHosts: "all" });

    expect(
      server.isOriginAllowed({ ...host, origin: "https://evil.example.com" })
    ).toBe(true);
  });

  it("compares the origin with a `Host` that `allowedHosts` lists", async () => {
    const server = await createServer({ allowedHosts: ["myapp.test"] });

    // A page on an IP literal, `localhost` or a name under it, reaching
    // this server through the listed name.
    for (const origin of [
      "http://203.0.113.7",
      "http://10.9.8.7:3000",
      "http://localhost:3000",
      "http://evil.localhost",
    ]) {
      expect(server.isOriginAllowed({ host: "myapp.test:8080", origin })).toBe(
        false
      );
    }

    expect(
      server.isOriginAllowed({
        host: "myapp.test:8080",
        origin: "http://myapp.test:8080",
      })
    ).toBe(true);
  });

  it("takes `client.webSocketURL.hostname` for a `Host`, not for an origin to trust", async () => {
    const server = await createServer({
      client: { webSocketURL: "ws://localhost:8080/ws" },
    });

    expect(server.checkHeader({ host: "localhost:8080" }, "host")).toBe(true);
    expect(server.isOriginAllowed({ ...host, origin: "http://10.9.8.7" })).toBe(
      false
    );

    const named = await createServer({
      client: { webSocketURL: "ws://dev.example:8080/ws" },
    });

    expect(named.checkHeader({ host: "dev.example:8080" }, "host")).toBe(true);
    expect(
      named.isOriginAllowed({
        host: "dev.example:8080",
        origin: "http://attacker.example",
      })
    ).toBe(false);
    // Its own page, browsed under that name, is still let in.
    expect(
      named.isOriginAllowed({
        host: "dev.example:8080",
        origin: "http://dev.example:8080",
      })
    ).toBe(true);
    expect(
      named.isOriginAllowed({
        host: "attacker.example",
        origin: "http://attacker.example",
      })
    ).toBe(false);
  });

  it("takes only a scheme ending in `-extension` for a browser extension", async () => {
    const server = await createServer({ host: "127.0.0.1" });

    for (const origin of [
      "chrome-extension://abcdef",
      "moz-extension://abcdef",
      "safari-web-extension://abcdef",
      "file:///index.html",
    ]) {
      expect(server.isOriginAllowed({ ...host, origin })).toBe(true);
    }

    for (const origin of [
      "http://evil-extension:8000",
      "https://evil-extension:8443",
      "http://a.b-extension:80",
    ]) {
      expect(server.isOriginAllowed({ ...host, origin })).toBe(false);
    }
  });

  it("still allows the origins `allowedHosts` lists", async () => {
    const server = await createServer({ allowedHosts: [".example.com"] });

    expect(
      server.isOriginAllowed({
        host: "dev.example.com:8080",
        origin: "https://app.example.com",
      })
    ).toBe(true);
  });
});
