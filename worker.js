
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Health check
    if (request.method === "GET" && url.pathname === "/") {
      return Response.json({
        service: "CHU Bingo Payment Worker",
        status: "running"
      });
    }

    // VERIFY.ET WEBHOOK
    if (url.pathname === "/verify/callback") {
      if (request.method !== "POST") {
        return new Response("Method not allowed", {
          status: 405
        });
      }

      const secret = env.VERIFY_ET_WEBHOOK_SECRET;

      if (!secret) {
        return new Response("Verify webhook secret missing", {
          status: 500
        });
      }

      const timestamp =
        request.headers.get("X-Webhook-Timestamp") || "";

      const signature =
        request.headers.get("X-Webhook-Signature") || "";

      const sentAt = Date.parse(timestamp);

      // Reject old or invalid requests
      if (
        !Number.isFinite(sentAt) ||
        Math.abs(Date.now() - sentAt) > 5 * 60 * 1000
      ) {
        return new Response("Invalid webhook timestamp", {
          status: 401
        });
      }

      // Read original body before parsing
      const body = await request.text();

      // Verify HMAC SHA-256
      const encoder = new TextEncoder();

      const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        {
          name: "HMAC",
          hash: "SHA-256"
        },
        false,
        ["sign"]
      );

      const digest = await crypto.subtle.sign(
        "HMAC",
        key,
        encoder.encode(timestamp + "." + body)
      );

      const expected = Array.from(
        new Uint8Array(digest)
      )
        .map(b => b.toString(16).padStart(2, "0"))
        .join("");

      const signatures = signature.split(",");

      const valid = signatures.some(part => {
        const received = part.trim().replace(/^sha256=/, "");

        if (!/^[a-f0-9]{64}$/i.test(received)) {
          return false;
        }

        let difference = 0;

        for (let i = 0; i < 64; i++) {
          difference |=
            expected.charCodeAt(i) ^
            received.toLowerCase().charCodeAt(i);
        }

        return difference === 0;
      });

      if (!valid) {
        return new Response("Invalid webhook signature", {
          status: 401
        });
      }

      // Verify.ET test: acknowledge without crediting wallet
      if (
        request.headers.get("X-Webhook-Test") === "true"
      ) {
        return new Response(null, { status: 204 });
      }

      let event;

      try {
        event = JSON.parse(body);
      } catch {
        return new Response("Invalid JSON", {
          status: 400
        });
      }

      if (event.event !== "verification.completed") {
        return new Response("Unsupported event", {
          status: 400
        });
      }

      console.log("Verify.ET event received", {
        eventId: request.headers.get("X-Webhook-Event-Id"),
        requestId: event.requestId,
        bank: event.data?.bank,
        status: event.data?.status,
        verified: event.data?.verified,
        amount: event.data?.amount
      });

      // Wallet crediting will be connected separately
      // after verification and payment matching are tested.

      return new Response(null, { status: 204 });
    }

    // EXISTING PAYO CALLBACK - PRESERVED
    if (url.pathname === "/payo/callback") {
      if (request.method !== "POST") {
        return new Response("Method not allowed", {
          status: 405
        });
      }

      const secret = env.PAYO_WEBHOOK_SECRET;

      if (!secret) {
        return new Response("Webhook secret missing", {
          status: 500
        });
      }

      const body = await request.text();

      const signature =
        request.headers.get("x-pygate-signature") || "";

      const match = signature.match(
        /^sha256=([a-f0-9]{64})$/i
      );

      if (!match) {
        return new Response("Invalid signature", {
          status: 401
        });
      }

      const encoder = new TextEncoder();

      const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        {
          name: "HMAC",
          hash: "SHA-256"
        },
        false,
        ["sign"]
      );

      const digest = await crypto.subtle.sign(
        "HMAC",
        key,
        encoder.encode(body)
      );

      const expected = Array.from(
        new Uint8Array(digest)
      )
        .map(b => b.toString(16).padStart(2, "0"))
        .join("");

      if (expected !== match[1].toLowerCase()) {
        return new Response(
          "Signature verification failed",
          { status: 401 }
        );
      }

      let event;

      try {
        event = JSON.parse(body);
      } catch {
        return new Response("Invalid JSON", {
          status: 400
        });
      }

      if (!event.orderId || !event.status) {
        return new Response("Invalid payment event", {
          status: 400
        });
      }

      console.log("Payo callback received", {
        orderId: event.orderId,
        status: event.status
      });

      return Response.json({
        received: true,
        verified: true,
        walletUpdated: false
      });
    }

    return new Response("Not found", {
      status: 404
    });
  }
};
