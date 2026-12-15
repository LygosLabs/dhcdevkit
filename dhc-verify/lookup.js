// Node CLI only. No DNS, proxy, credentials, redirects or peer-selected URLs.
import { get } from "node:http";
import { MAX_FRAME_SIZE } from "../hdk-js/dist/index.js";
import { readRecord } from "./json.js";

function read(port, path, limit) {
  return new Promise((resolve, reject) => {
    const req = get(
      {
        hostname: "127.0.0.1",
        port,
        path,
        agent: false,
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(5000),
      },
      async (res) => {
        try {
          if (res.statusCode !== 200) throw new Error("Oracle returned HTTP " + res.statusCode);
          const chunks = [];
          let size = 0;
          for await (const chunk of res) {
            size += chunk.length;
            if (size > limit) throw new Error("Oracle reply exceeds the size limit.");
            chunks.push(chunk);
          }
          resolve(Buffer.concat(chunks));
        } catch (error) {
          res.destroy();
          reject(error);
        }
      },
    );
    req.once("error", reject);
  });
}

export function localLookups(urls) {
  const ports = urls.map((url) => {
    const port = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/?$/.exec(url)?.[1];
    if (!port || Number(port) > 65535)
      throw new Error("Use a loopback oracle URL of the form http://127.0.0.1:PORT.");
    return Number(port);
  });
  return async (keys, eventId) => {
    if (keys.length !== ports.length)
      throw new Error("Supply a local URL for each oracle in the agreed order.");
    await Promise.all(
      ports.map(async (port, i) => {
        if (readRecord(await read(port, "/v1/key", 1024)) !== keys[i])
          throw new Error("Local oracle key differs from the trusted key.");
      }),
    );
    return Promise.all(
      ports.map((port) => read(port, "/v1/events/" + eventId + "/announcement", MAX_FRAME_SIZE)),
    );
  };
}
