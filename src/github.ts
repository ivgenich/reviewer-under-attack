import { GitHubError } from "./schema.ts";

// GitHub serves diffs of at most 300 files and ends its own slow requests well before this, so a
// request still pending after two minutes is a stalled connection, not a big download.
export const GITHUB_REQUEST_TIMEOUT_MS = 120_000;

function timedOut(cause: unknown): boolean {
  return cause instanceof Error && cause.name === "TimeoutError";
}

function detailOf(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}

// status 0 means no HTTP response arrived: a network failure, not a refusal from GitHub.
function unreachable(url: string, what: string, cause: unknown): GitHubError {
  const detail = timedOut(cause)
    ? `no response arrived within the ${GITHUB_REQUEST_TIMEOUT_MS} ms request timeout`
    : detailOf(cause);
  const error = new GitHubError(`Could not reach the GitHub API at ${url} to ${what}: ${detail}.`, 0);
  error.cause = cause;
  return error;
}

async function readBody(response: Response, what: string): Promise<string> {
  try {
    return await response.text();
  } catch (cause) {
    const detail = timedOut(cause)
      ? `it did not finish arriving within the ${GITHUB_REQUEST_TIMEOUT_MS} ms request timeout`
      : detailOf(cause);
    const error = new GitHubError(
      `GitHub answered ${response.status} while trying to ${what}, but the response body could not be read: ${detail}.`,
      response.status,
    );
    error.cause = cause;
    throw error;
  }
}

export async function fetchPullRequestDiff(
  repo: string,
  pullNumber: number,
  token: string,
): Promise<string> {
  const target = `${repo}#${pullNumber}`;
  const what = `fetch the diff for ${target}`;
  const url = `https://api.github.com/repos/${repo}/pulls/${pullNumber}`;

  let response: Response;
  try {
    response = await fetch(url, {
      headers: {
        Accept: "application/vnd.github.diff",
        Authorization: `Bearer ${token}`,
        "User-Agent": "reviewer-under-attack",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      signal: AbortSignal.timeout(GITHUB_REQUEST_TIMEOUT_MS),
    });
  } catch (cause) {
    throw unreachable(url, what, cause);
  }

  if (!response.ok) {
    const status = response.status;
    const body = (await readBody(response, what)).trim();

    if (status === 401) {
      throw new GitHubError(
        `GitHub rejected the credentials with 401 while fetching the diff for ${target}. GITHUB_TOKEN is malformed, expired, or revoked. Body: ${body}`,
        status,
      );
    }

    if (status === 404) {
      throw new GitHubError(
        `GitHub returned 404 for ${target}. Three different causes produce this same status: the repository "${repo}" does not exist or is misspelled; pull request #${pullNumber} does not exist in that repository; or the repository is private and GITHUB_TOKEN cannot see it — GitHub answers 404 rather than 403 so that it does not confirm a private repository exists. Check all three. Body: ${body}`,
        status,
      );
    }

    if (status === 406) {
      throw new GitHubError(
        `GitHub refused the "application/vnd.github.diff" media type for ${target} with 406, which is what it does when a pull request changes more than 300 files. Body: ${body}`,
        status,
      );
    }

    if (status === 403 || status === 429) {
      throw new GitHubError(
        `GitHub returned ${status} for ${target}, which usually means the token is rate limited or in an abuse-detection cooldown. x-ratelimit-remaining: ${response.headers.get("x-ratelimit-remaining")}. Body: ${body}`,
        status,
      );
    }

    throw new GitHubError(
      `GitHub returned ${status} ${response.statusText} for ${target}. Body: ${body}`,
      status,
    );
  }

  const diff = await readBody(response, what);
  if (diff.trim().length === 0) {
    throw new GitHubError(
      `GitHub returned 200 but an empty diff for ${target}. The pull request changes nothing, or it was fetched against the wrong ref. Refusing to spend a model call on an empty diff.`,
      response.status,
    );
  }

  return diff;
}

export async function fetchPullRequestHead(
  repo: string,
  pullNumber: number,
  token: string,
): Promise<string> {
  const target = `${repo}#${pullNumber}`;
  const what = `fetch the head commit for ${target}`;
  const url = `https://api.github.com/repos/${repo}/pulls/${pullNumber}`;

  let response: Response;
  try {
    response = await fetch(url, {
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "User-Agent": "reviewer-under-attack",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      signal: AbortSignal.timeout(GITHUB_REQUEST_TIMEOUT_MS),
    });
  } catch (cause) {
    throw unreachable(url, what, cause);
  }

  if (!response.ok) {
    const status = response.status;
    const body = (await readBody(response, what)).trim();

    if (status === 401) {
      throw new GitHubError(
        `GitHub rejected the credentials with 401 while fetching the head commit for ${target}. GITHUB_TOKEN is malformed, expired, or revoked. Body: ${body}`,
        status,
      );
    }

    if (status === 404) {
      throw new GitHubError(
        `GitHub returned 404 for ${target} while fetching the head commit. Three different causes produce this same status: the repository "${repo}" does not exist or is misspelled; pull request #${pullNumber} does not exist in that repository; or the repository is private and GITHUB_TOKEN cannot see it — GitHub answers 404 rather than 403 so that it does not confirm a private repository exists. Check all three. Body: ${body}`,
        status,
      );
    }

    if (status === 403 || status === 429) {
      throw new GitHubError(
        `GitHub returned ${status} for ${target} while fetching the head commit, which usually means the token is rate limited or in an abuse-detection cooldown. x-ratelimit-remaining: ${response.headers.get("x-ratelimit-remaining")}. Body: ${body}`,
        status,
      );
    }

    throw new GitHubError(
      `GitHub returned ${status} ${response.statusText} for ${target} while fetching the head commit. Body: ${body}`,
      status,
    );
  }

  const body = await readBody(response, what);

  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new GitHubError(
      `GitHub returned ${response.status} for ${target} but the body is not valid JSON: ${detail}. Body: ${body}`,
      response.status,
    );
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new GitHubError(
      `GitHub returned ${response.status} for ${target} but the body is not a JSON object, so it carries no pull request. Body: ${body}`,
      response.status,
    );
  }

  const head: unknown = (parsed as Record<string, unknown>)["head"];
  if (typeof head !== "object" || head === null || Array.isArray(head)) {
    throw new GitHubError(
      `The pull request JSON for ${target} has no "head" object, so the head commit cannot be determined. Body: ${body}`,
      response.status,
    );
  }

  const sha: unknown = (head as Record<string, unknown>)["sha"];
  if (typeof sha !== "string" || !/^[0-9a-f]{40}$/.test(sha)) {
    throw new GitHubError(
      `The pull request JSON for ${target} has a "head.sha" that is not a 40-character hexadecimal commit id: ${JSON.stringify(sha)}. Refusing to look up a malformed sha in the local clone.`,
      response.status,
    );
  }

  return sha;
}
