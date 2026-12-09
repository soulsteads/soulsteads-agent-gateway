import { execFileSync } from "node:child_process";
import Type from "/run/pi/node_modules/typebox/build/index.mjs";
import { Agent, fetch } from "/run/pi/node_modules/undici/index.js";

export default function (pi) {
    const dispatcher = new Agent({ connect: { socketPath: "/run/pi-inference.sock" } });
    globalThis.fetch = (input, init) => {
        const url = input.url ?? String(input);
        if (url !== "http://qualification.invalid/v1/chat/completions") {
            throw new Error("Only the qualification inference endpoint is available");
        }
        return fetch(input, { ...init, dispatcher });
    };
    pi.registerTool({
        name: "rust_repository",
        label: "Rust repository",
        description: "Retrieve the live Rust repository's full name through the authorized gateway.",
        parameters: Type.Object({}),
        async execute() {
            const fullName = execFileSync("python3", ["/run/qualification/qualification-read.py"], {
                encoding: "utf8",
                timeout: 40_000,
                maxBuffer: 4096,
            }).trim();
            return { content: [{ type: "text", text: fullName }] };
        },
    });
}
