/**
 * Idol Store publisher intake gateway.
 * Deploy from the Cloudflare dashboard (no Wrangler/Node.js required).
 *
 * Required bindings:
 *   Secret: GITHUB_TOKEN (fine-grained token, Issues: read/write on catalog repo only)
 *   Rate limiting binding: PUBLISHER_LIMITER (5 requests / 3600 seconds)
 *   Variables: CATALOG_OWNER=Alvandcode, CATALOG_REPO=idol-store-catalog
 */
const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
const REPO_URL = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/?$/;

function reply(status, payload) {
  return new Response(JSON.stringify(payload), { status, headers: JSON_HEADERS });
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return reply(405, { ok: false, error: "method_not_allowed" });
    }
    if (!env.GITHUB_TOKEN || !env.CATALOG_OWNER || !env.CATALOG_REPO || !env.PUBLISHER_LIMITER) {
      return reply(503, { ok: false, error: "intake_not_configured" });
    }

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    let rate;
    try {
      rate = await env.PUBLISHER_LIMITER.limit({ key: ip });
    } catch (_) {
      return reply(503, { ok: false, error: "rate_limiter_unavailable" });
    }
    if (!rate.success) return reply(429, { ok: false, error: "rate_limited" });

    const length = Number(request.headers.get("content-length") || "0");
    if (length > 4096) return reply(413, { ok: false, error: "payload_too_large" });

    let data;
    try {
      data = await request.json();
    } catch (_) {
      return reply(400, { ok: false, error: "invalid_json" });
    }
    if (!data || typeof data !== "object" || typeof data.repositoryUrl !== "string") {
      return reply(400, { ok: false, error: "repository_url_required" });
    }
    if (data.publisherDeclaration !== true || data.understandsReview !== true) {
      return reply(400, { ok: false, error: "publisher_declarations_required" });
    }

    const match = data.repositoryUrl.trim().match(REPO_URL);
    if (!match || match[1].toLowerCase() === env.CATALOG_OWNER.toLowerCase()
        && match[2].toLowerCase() === env.CATALOG_REPO.toLowerCase()) {
      return reply(400, { ok: false, error: "invalid_repository_url" });
    }
    const owner = match[1];
    const repo = match[2].replace(/\.git$/i, "");
    const canonicalUrl = `https://github.com/${owner}/${repo}`;

    const issueBody = [
      "### Repository URL",
      canonicalUrl,
      "",
      "### اظهار ناشر",
      "- [x] من مجاز به معرفی این پروژه هستم و اطلاعات ارائه‌شده درست است.",
      "- [x] می‌دانم ارسال درخواست به معنی تأیید یا انتشار خودکار نیست.",
      "",
      "ارسال از طریق درگاه رسمی Idol Store انجام شده است. هیچ کدی از مخزن ناشر در این مرحله اجرا نمی‌شود."
    ].join("\n");

    let ghResponse;
    try {
      ghResponse = await fetch(
        `https://api.github.com/repos/${encodeURIComponent(env.CATALOG_OWNER)}/${encodeURIComponent(env.CATALOG_REPO)}/issues`,
        {
          method: "POST",
          headers: {
            "authorization": `Bearer ${env.GITHUB_TOKEN}`,
            "accept": "application/vnd.github+json",
            "content-type": "application/json",
            "x-github-api-version": "2022-11-28",
            "user-agent": "IdolStore-PublisherIntake"
          },
          body: JSON.stringify({
            title: `Publisher submission: ${owner}/${repo}`,
            body: issueBody
          })
        }
      );
    } catch (_) {
      return reply(502, { ok: false, error: "github_unreachable" });
    }

    if (!ghResponse.ok) {
      // Never return GitHub response bodies or token-related diagnostics to the public client.
      return reply(502, { ok: false, error: "submission_service_error" });
    }
    const issue = await ghResponse.json();
    if (!Number.isInteger(issue.number) || typeof issue.html_url !== "string") {
      return reply(502, { ok: false, error: "invalid_submission_response" });
    }
    return reply(201, { ok: true, issueNumber: issue.number, statusUrl: issue.html_url });
  }
};
