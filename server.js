const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const crypto = require("crypto");
const https = require("https");
const { Pool } = require("pg");

const app = express();

// Skorlar PostgreSQL BIGINT + Android Long olarak taşınır. Node.js tarafında JSON sayı
// hassasiyetini korumak için bütün istemci kaynaklı skorları MAX_SAFE_INTEGER içinde tutarız.
// Bu sınır 2 milyarın yaklaşık 4,5 milyon katıdır ve mevcut oyun ekonomisinin çok üzerindedir.
const MAX_SAFE_SCORE = Number.MAX_SAFE_INTEGER;
function safeScoreNumber(value, fallback = 0) {
  const parsed = Number(value);
  const fallbackNumber = Number(fallback);
  const candidate = Number.isFinite(parsed) ? parsed : (Number.isFinite(fallbackNumber) ? fallbackNumber : 0);
  return Math.max(0, Math.min(MAX_SAFE_SCORE, Math.floor(candidate)));
}

const SERVER_BUILD_ID = "shared-game-flow-v57-puzzle-refinements";
console.log(`SERVER_BUILD_ID=${SERVER_BUILD_ID}`);

// Render reverse proxy arkasında gerçek istemci IP'sini req.ip üzerinden alabilmek için tek proxy hop'una güven.
// Farklı bir topoloji kullanıyorsan TRUST_PROXY_HOPS ortam değişkenini buna göre ayarla.
const TRUST_PROXY_HOPS = Math.max(0, Math.min(5, Number(process.env.TRUST_PROXY_HOPS || 1) || 1));
if (TRUST_PROXY_HOPS > 0) app.set("trust proxy", TRUST_PROXY_HOPS);

// Harici Redis gerektirmeyen hafif, instance-bazlı rate limiter.
// Birden fazla Render instance varsa limitler instance başınadır; yine de kaba kuvvet / spam maliyetini ciddi düşürür.
const securityRateBuckets = new Map();
const SECURITY_RATE_BUCKET_MAX_KEYS = Math.max(
  5_000,
  Math.min(200_000, Number(process.env.SECURITY_RATE_BUCKET_MAX_KEYS || 50_000) || 50_000)
);

function cleanRateLimitKey(value) {
  return String(value || "unknown").trim().slice(0, 180) || "unknown";
}

function forwardedClientIp(req) {
  const forwarded = String(req?.headers?.["x-forwarded-for"] || "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  if (TRUST_PROXY_HOPS > 0 && forwarded.length > 0) {
    // Sağdan say: istemcinin sahte bir X-Forwarded-For öneki eklemesi limiti aşmak için kullanılamaz.
    const trustedIndex = Math.max(0, forwarded.length - TRUST_PROXY_HOPS);
    return cleanRateLimitKey(forwarded[trustedIndex]);
  }
  return cleanRateLimitKey(req?.socket?.remoteAddress || req?.connection?.remoteAddress || "unknown");
}

function consumeSecurityRateLimit(scope, key, maxRequests, windowMs) {
  const now = Date.now();
  const bucketKey = `${scope}:${cleanRateLimitKey(key)}`;
  let bucket = securityRateBuckets.get(bucketKey);
  if (!bucket || now >= bucket.resetAt) {
    bucket = { count: 0, resetAt: now + windowMs };
    securityRateBuckets.set(bucketKey, bucket);
  }
  if (bucket.count >= maxRequests) {
    return { allowed: false, retryAfterMs: Math.max(1, bucket.resetAt - now) };
  }
  bucket.count += 1;
  return { allowed: true, retryAfterMs: 0 };
}

function createHttpRateLimiter({ scope, maxRequests, windowMs, key }) {
  return (req, res, next) => {
    const keyValue = key ? key(req) : (req.ip || forwardedClientIp(req));
    const result = consumeSecurityRateLimit(scope, keyValue, maxRequests, windowMs);
    if (!result.allowed) {
      res.set("Retry-After", String(Math.max(1, Math.ceil(result.retryAfterMs / 1000))));
      res.status(429).json({
        ok: false,
        code: "RATE_LIMITED",
        message: "Çok fazla istek gönderildi. Lütfen kısa süre sonra tekrar deneyin.",
      });
      return;
    }
    next();
  };
}

const generalHttpRateLimit = createHttpRateLimiter({
  scope: "http-general",
  maxRequests: Math.max(120, Math.min(5_000, Number(process.env.HTTP_RATE_LIMIT_PER_MINUTE || 900) || 900)),
  windowMs: 60_000,
});
const guestAuthRateLimit = createHttpRateLimiter({
  scope: "auth-guest",
  maxRequests: Math.max(5, Math.min(100, Number(process.env.GUEST_AUTH_RATE_LIMIT_10M || 30) || 30)),
  windowMs: 10 * 60_000,
});
const playGamesAuthRateLimit = createHttpRateLimiter({
  scope: "auth-play-games",
  maxRequests: Math.max(5, Math.min(120, Number(process.env.PLAY_GAMES_AUTH_RATE_LIMIT_10M || 40) || 40)),
  windowMs: 10 * 60_000,
});
const gameplayAcquireRateLimit = createHttpRateLimiter({
  scope: "game-session-acquire",
  maxRequests: Math.max(10, Math.min(240, Number(process.env.GAME_SESSION_ACQUIRE_RATE_LIMIT_PER_MINUTE || 60) || 60)),
  windowMs: 60_000,
  key: (req) => req.auth?.sub || req.ip || forwardedClientIp(req),
});
const challengeMutationRateLimit = createHttpRateLimiter({
  scope: "challenge-mutation",
  maxRequests: Math.max(30, Math.min(600, Number(process.env.CHALLENGE_RATE_LIMIT_PER_MINUTE || 180) || 180)),
  windowMs: 60_000,
  key: (req) => req.auth?.sub || req.ip || forwardedClientIp(req),
});

const rateCleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [key, bucket] of securityRateBuckets.entries()) {
    if (now >= bucket.resetAt) securityRateBuckets.delete(key);
  }
  while (securityRateBuckets.size > SECURITY_RATE_BUCKET_MAX_KEYS) {
    const oldestKey = securityRateBuckets.keys().next().value;
    if (oldestKey === undefined) break;
    securityRateBuckets.delete(oldestKey);
  }
}, 5 * 60_000);
rateCleanupTimer.unref?.();

app.use(generalHttpRateLimit);

const ENABLE_REALTIME_LOGS = process.env.ENABLE_REALTIME_LOGS === "true";
function realtimeLog(...args) {
  if (ENABLE_REALTIME_LOGS) console.log(...args);
}

if (process.env.ENABLE_HTTP_REQUEST_LOGS === "true") {
  app.use((req, res, next) => {
    console.log(
      "HTTP request:",
      req.method,
      req.url,
      "ua:",
      req.headers["user-agent"] || "-"
    );
    next();
  });
}

app.use(express.json({ limit: "64kb" }));

const server = http.createServer(app);

const SOCKET_PATH = "/socket.io/";
const DATABASE_URL = process.env.DATABASE_URL;

const GOOGLE_WEB_CLIENT_ID = process.env.GOOGLE_WEB_CLIENT_ID || "";
const GOOGLE_WEB_CLIENT_SECRET = process.env.GOOGLE_WEB_CLIENT_SECRET || "";
const PLAY_GAMES_APP_ID = process.env.PLAY_GAMES_APP_ID || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const SESSION_TTL_SECONDS = Number(process.env.SESSION_TTL_SECONDS || 24 * 60 * 60);
// Gameplay heartbeat yoktur. Aktif oyun kilidi yalnız oyun başlangıcı/bitimi ve zaten var olan
// authoritative HTTP/Socket trafiğiyle yönetilir. Aynı cihaz yeni sessionId alırsa newest-wins;
// farklı cihazdaki süresi dolmamış aktif oyun ise yeni acquire isteğini engeller.
const GAMEPLAY_SESSION_ACTIVE_TTL_SECONDS = Math.max(10 * 60, Math.min(6 * 60 * 60,
  Number(process.env.GAMEPLAY_SESSION_ACTIVE_TTL_SECONDS || 30 * 60) || 30 * 60));
const GAMEPLAY_SESSION_RENEW_BEFORE_SECONDS = Math.max(60, Math.min(10 * 60,
  Number(process.env.GAMEPLAY_SESSION_RENEW_BEFORE_SECONDS || 10 * 60) || 10 * 60,
  Math.floor(GAMEPLAY_SESSION_ACTIVE_TTL_SECONDS / 2)));

function assertSecurityEnvironment() {
  const missing = [];
  if (!DATABASE_URL) missing.push("DATABASE_URL");
  if (!GOOGLE_WEB_CLIENT_ID) missing.push("GOOGLE_WEB_CLIENT_ID");
  if (!GOOGLE_WEB_CLIENT_SECRET) missing.push("GOOGLE_WEB_CLIENT_SECRET");
  if (!PLAY_GAMES_APP_ID) missing.push("PLAY_GAMES_APP_ID");
  if (!SESSION_SECRET || SESSION_SECRET.length < 32) missing.push("SESSION_SECRET (en az 32 karakter)");
  if (missing.length > 0) {
    throw new Error(`Güvenli oturum için eksik değişkenler: ${missing.join(", ")}`);
  }
}

function base64UrlEncode(value) {
  return Buffer.from(value).toString("base64url");
}

function base64UrlDecode(value) {
  return Buffer.from(value, "base64url").toString("utf8");
}

function signSessionPayload(encodedPayload) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(encodedPayload).digest("base64url");
}

function createSessionToken(playerId) {
  if (!SESSION_SECRET) throw new Error("SESSION_SECRET tanımlı değil.");
  const nowSeconds = Math.floor(Date.now() / 1000);
  const encodedPayload = base64UrlEncode(JSON.stringify({
    sub: String(playerId),
    iat: nowSeconds,
    exp: nowSeconds + SESSION_TTL_SECONDS,
    aud: "target-number-api",
    nonce: crypto.randomBytes(12).toString("hex"),
  }));
  return `${encodedPayload}.${signSessionPayload(encodedPayload)}`;
}

function verifySessionToken(token) {
  if (!SESSION_SECRET || !token) return null;
  const parts = String(token).split(".");
  if (parts.length !== 2) return null;
  const [encodedPayload, signature] = parts;
  const expected = signSessionPayload(encodedPayload);
  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) return null;
  try {
    const payload = JSON.parse(base64UrlDecode(encodedPayload));
    const nowSeconds = Math.floor(Date.now() / 1000);
    if (!payload.sub || payload.aud !== "target-number-api" || Number(payload.exp || 0) <= nowSeconds) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

function bearerToken(req) {
  const header = String(req.headers.authorization || "");
  return header.startsWith("Bearer ") ? header.slice(7).trim() : "";
}

function requireAuth(req, res, next) {
  const session = verifySessionToken(bearerToken(req));
  if (!session) {
    res.status(401).json({ ok: false, code: "AUTH_REQUIRED", message: "Güvenli oyuncu oturumu gerekli." });
    return;
  }
  req.auth = session;
  next();
}

function postFormJson(urlString, form) {
  return new Promise((resolve, reject) => {
    const body = new URLSearchParams(form).toString();
    const url = new URL(urlString);
    const request = https.request({
      hostname: url.hostname,
      port: 443,
      path: `${url.pathname}${url.search}`,
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "Content-Length": Buffer.byteLength(body),
        Accept: "application/json",
      },
      timeout: 15_000,
    }, (response) => {
      let text = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { text += chunk; });
      response.on("end", () => {
        let json;
        try { json = JSON.parse(text || "{}"); } catch (_) { json = {}; }
        if ((response.statusCode || 500) < 200 || (response.statusCode || 500) >= 300) {
          reject(new Error(json.error_description || json.error || `Google OAuth HTTP ${response.statusCode}`));
          return;
        }
        resolve(json);
      });
    });
    request.on("timeout", () => request.destroy(new Error("Google OAuth zaman aşımı.")));
    request.on("error", reject);
    request.end(body);
  });
}

function getJsonWithBearer(urlString, accessToken) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlString);
    const request = https.request({
      hostname: url.hostname,
      port: 443,
      path: `${url.pathname}${url.search}`,
      method: "GET",
      headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
      timeout: 15_000,
    }, (response) => {
      let text = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => { text += chunk; });
      response.on("end", () => {
        let json;
        try { json = JSON.parse(text || "{}"); } catch (_) { json = {}; }
        if ((response.statusCode || 500) < 200 || (response.statusCode || 500) >= 300) {
          reject(new Error(json.error?.message || json.message || `Google Games HTTP ${response.statusCode}`));
          return;
        }
        resolve(json);
      });
    });
    request.on("timeout", () => request.destroy(new Error("Google Games doğrulaması zaman aşımına uğradı.")));
    request.on("error", reject);
    request.end();
  });
}

async function exchangePlayGamesAuthCode(authCode) {
  if (!GOOGLE_WEB_CLIENT_ID || !GOOGLE_WEB_CLIENT_SECRET || !PLAY_GAMES_APP_ID) {
    const error = new Error("Sunucu Google Play Games değişkenleri eksik.");
    error.statusCode = 503;
    throw error;
  }
  const tokenJson = await postFormJson("https://oauth2.googleapis.com/token", {
    code: String(authCode || ""),
    client_id: GOOGLE_WEB_CLIENT_ID,
    client_secret: GOOGLE_WEB_CLIENT_SECRET,
    redirect_uri: "",
    grant_type: "authorization_code",
  });
  const accessToken = String(tokenJson.access_token || "");
  if (!accessToken) throw new Error("Google erişim jetonu alınamadı.");
  const verifyJson = await getJsonWithBearer(
    `https://www.googleapis.com/games/v1/applications/${encodeURIComponent(PLAY_GAMES_APP_ID)}/verify`,
    accessToken
  );
  const verifiedPlayerId = safeLeaderboardPlayerId(verifyJson.player_id);
  if (!verifiedPlayerId) throw new Error("Play Games oyuncu kimliği doğrulanamadı.");
  // Eski Android sürümleri ve mevcut leaderboard satırları Play Games
  // kimliğini pg_ önekiyle saklıyor. Aynı biçimi koruyarak hesapların
  // güncelleme sonrasında iki ayrı oyuncuya bölünmesini engelle.
  return verifiedPlayerId.startsWith("pg_")
    ? verifiedPlayerId
    : `pg_${verifiedPlayerId}`.slice(0, 96);
}


const pool = DATABASE_URL
  ? new Pool({
      connectionString: DATABASE_URL,
      ssl:
        DATABASE_URL.includes("localhost") ||
        DATABASE_URL.includes("127.0.0.1")
          ? false
          : { rejectUnauthorized: false },
      max: Number(process.env.PG_POOL_MAX || 10),
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
    })
  : null;

async function initDatabase() {
  if (!pool) {
    console.warn(
      "DATABASE_URL tanımlı değil. Skor tablosu endpointleri veritabanı olmadan çalışmaz."
    );
    return;
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS players (
      player_id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      country TEXT NOT NULL DEFAULT 'TR',
      username_user_set BOOLEAN NOT NULL DEFAULT FALSE,
      username_change_count INTEGER NOT NULL DEFAULT 0 CHECK (username_change_count >= 0),
      username_last_changed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS schema_migrations (
      migration_id TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    -- Ağır cleanup'ların her Render restartında / her instance'ta tekrar çalışmasını önleyen
    -- çok küçük bakım kilidi. Her iş için yalnız son başarılı claim zamanı tutulur.
    CREATE TABLE IF NOT EXISTS maintenance_state (
      task_key TEXT PRIMARY KEY,
      last_run_at TIMESTAMPTZ NOT NULL DEFAULT TO_TIMESTAMP(0)
    );

    CREATE TABLE IF NOT EXISTS player_game_sessions (
      player_id TEXT PRIMARY KEY REFERENCES players(player_id) ON DELETE CASCADE,
      session_id TEXT NOT NULL,
      device_id TEXT NOT NULL,
      game_key TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      protocol_version INTEGER NOT NULL DEFAULT 4
    );

    -- Eski heartbeat/lease tablosu kalıcı oyuncu verisi değildir. V3'e geçişte yalnızca
    -- legacy lease kolonları gerçekten varsa bir kez düşürülüp yeni sessionId şeması kurulur.
    DO $game_session_v3$
    BEGIN
      IF NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE migration_id = 'game_session_v3_newest_wins'
      ) THEN
        IF EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_schema = 'public' AND table_name = 'player_game_sessions' AND column_name = 'lease_id'
        ) THEN
          DROP TABLE player_game_sessions;
          CREATE TABLE player_game_sessions (
            player_id TEXT PRIMARY KEY REFERENCES players(player_id) ON DELETE CASCADE,
            session_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            game_key TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            protocol_version INTEGER NOT NULL DEFAULT 4
          );
        END IF;
        INSERT INTO schema_migrations (migration_id)
        VALUES ('game_session_v3_newest_wins')
        ON CONFLICT (migration_id) DO NOTHING;
      END IF;
    END
    $game_session_v3$;

    -- V4: heartbeat olmadan iki cihazda eşzamanlı oyunu engellemek için aktif oyun son kullanma
    -- zamanı eklenir. V3'ten kalan satırlar deploy anında bilerek expired yapılır; böylece eski
    -- sürümden kalmış bir session başka cihazı gereksiz yere kilitlemez. Bu migration yalnız 1 kez çalışır.
    DO $game_session_v4$
    BEGIN
      IF NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE migration_id = 'game_session_v4_cross_device_active_lock'
      ) THEN
        IF NOT EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_schema = 'public' AND table_name = 'player_game_sessions' AND column_name = 'expires_at'
        ) THEN
          ALTER TABLE player_game_sessions ADD COLUMN expires_at TIMESTAMPTZ;
        END IF;
        UPDATE player_game_sessions
        SET expires_at = NOW()
        WHERE expires_at IS NULL;
        ALTER TABLE player_game_sessions ALTER COLUMN expires_at SET NOT NULL;
        ALTER TABLE player_game_sessions ALTER COLUMN protocol_version SET DEFAULT 4;
        INSERT INTO schema_migrations (migration_id)
        VALUES ('game_session_v4_cross_device_active_lock')
        ON CONFLICT (migration_id) DO NOTHING;
      END IF;
    END
    $game_session_v4$;

    CREATE UNIQUE INDEX IF NOT EXISTS idx_player_game_sessions_session_id
      ON player_game_sessions (session_id);

    -- Hesaba ortak kaynaklar yalnız bu tabloda tutulur. Oyun-bazlı ilerleme/skor
    -- player_game_progress içinde, yalnız ihtiyaç olduğunda oluşturulur.
    CREATE TABLE IF NOT EXISTS player_progress (
      player_id TEXT PRIMARY KEY REFERENCES players(player_id) ON DELETE CASCADE,
      total_xp INTEGER NOT NULL DEFAULT 0 CHECK (total_xp >= 0),
      tournament_tickets INTEGER NOT NULL DEFAULT 0 CHECK (tournament_tickets BETWEEN 0 AND 9999),
      tournament_reward_day_key TEXT NOT NULL DEFAULT '',
      tournament_rewarded_tickets_today INTEGER NOT NULL DEFAULT 0
        CHECK (tournament_rewarded_tickets_today BETWEEN 0 AND 15),
      hundred_daily_key TEXT NOT NULL DEFAULT '',
      hundred_daily_base_used_count INTEGER NOT NULL DEFAULT 0
        CHECK (hundred_daily_base_used_count BETWEEN 0 AND 2),
      hundred_daily_ad_used BOOLEAN NOT NULL DEFAULT FALSE,
      hundred_rewarded_rights INTEGER NOT NULL DEFAULT 0
        CHECK (hundred_rewarded_rights BETWEEN 0 AND 2),
      game_rights INTEGER NOT NULL DEFAULT 10 CHECK (game_rights BETWEEN 0 AND 10),
      game_rights_refill_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      diamond_balance INTEGER NOT NULL DEFAULT 0 CHECK (diamond_balance >= 0),
      level_reward_claimed_through INTEGER NOT NULL DEFAULT 0
        CHECK (level_reward_claimed_through BETWEEN 0 AND 1000),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS tournament_tickets INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS tournament_reward_day_key TEXT NOT NULL DEFAULT '';
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS tournament_rewarded_tickets_today INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS hundred_daily_key TEXT NOT NULL DEFAULT '';
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS hundred_daily_base_used_count INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS hundred_daily_ad_used BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS hundred_rewarded_rights INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS game_rights INTEGER NOT NULL DEFAULT 10;
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS game_rights_refill_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS diamond_balance INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE player_progress
      ADD COLUMN IF NOT EXISTS level_reward_claimed_through INTEGER NOT NULL DEFAULT 0;

    UPDATE player_progress
    SET tournament_tickets = LEAST(GREATEST(tournament_tickets, 0), 9999),
        tournament_rewarded_tickets_today = LEAST(GREATEST(tournament_rewarded_tickets_today, 0), 15),
        hundred_daily_base_used_count = LEAST(GREATEST(hundred_daily_base_used_count, 0), 2),
        hundred_rewarded_rights = LEAST(GREATEST(hundred_rewarded_rights, 0), 2),
        game_rights = LEAST(GREATEST(game_rights, 0), 10),
        diamond_balance = GREATEST(diamond_balance, 0),
        level_reward_claimed_through = LEAST(GREATEST(level_reward_claimed_through, 0), 1000);

    DO $shared_progress_constraints_v8$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'player_progress_tournament_tickets_check_v8' AND conrelid = 'player_progress'::regclass) THEN
        ALTER TABLE player_progress ADD CONSTRAINT player_progress_tournament_tickets_check_v8 CHECK (tournament_tickets BETWEEN 0 AND 9999);
      END IF;
      IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'player_progress_tournament_rewarded_tickets_today_check_v8' AND conrelid = 'player_progress'::regclass) THEN
        ALTER TABLE player_progress ADD CONSTRAINT player_progress_tournament_rewarded_tickets_today_check_v8 CHECK (tournament_rewarded_tickets_today BETWEEN 0 AND 15);
      END IF;
      IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'player_progress_hundred_daily_base_used_count_check_v8' AND conrelid = 'player_progress'::regclass) THEN
        ALTER TABLE player_progress ADD CONSTRAINT player_progress_hundred_daily_base_used_count_check_v8 CHECK (hundred_daily_base_used_count BETWEEN 0 AND 2);
      END IF;
      IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'player_progress_hundred_rewarded_rights_check_v8' AND conrelid = 'player_progress'::regclass) THEN
        ALTER TABLE player_progress ADD CONSTRAINT player_progress_hundred_rewarded_rights_check_v8 CHECK (hundred_rewarded_rights BETWEEN 0 AND 2);
      END IF;
    END
    $shared_progress_constraints_v8$;

    DROP TABLE IF EXISTS player_lobby_bot_history;

    ALTER TABLE players
      ADD COLUMN IF NOT EXISTS username_user_set BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE players
      ADD COLUMN IF NOT EXISTS username_change_count INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE players
      ADD COLUMN IF NOT EXISTS username_last_changed_at TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS guest_credentials (
      guest_id TEXT PRIMARY KEY,
      secret_hash TEXT NOT NULL,
      linked_player_id TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      linked_at TIMESTAMPTZ
    );

    CREATE INDEX IF NOT EXISTS idx_guest_credentials_linked_player
      ON guest_credentials (linked_player_id);

    -- Bir Play Games hesabına yalnızca tek bir guest geçmişinin aktarılmasına izin verir.
    -- target_player_id PRIMARY KEY ve guest_id UNIQUE birlikte hem hedef hem kaynak tarafında
    -- tekrar/yarış durumlarını transaction seviyesinde engeller.
    CREATE TABLE IF NOT EXISTS play_games_guest_migrations (
      target_player_id TEXT PRIMARY KEY REFERENCES players(player_id) ON DELETE CASCADE,
      guest_id TEXT NOT NULL UNIQUE,
      migrated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    -- Daha önce guest -> PGS aktarımı yapılmış hesapları da korumaya al. Aynı PGS'ye geçmişte
    -- birden fazla guest bağlanmışsa en eski bağlantı seçilir ve hedef hesap bundan sonra yeni
    -- guest aktarımı kabul etmez. Tarama yalnızca bu migration ilk kez deploy edildiğinde çalışır.
    DO $guest_migration_guard_backfill$
    BEGIN
      IF NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE migration_id = 'guest_migration_guard_v1_20260814'
      ) THEN
        INSERT INTO play_games_guest_migrations (target_player_id, guest_id, migrated_at)
        SELECT DISTINCT ON (gc.linked_player_id)
          gc.linked_player_id,
          gc.guest_id,
          COALESCE(gc.linked_at, gc.updated_at, NOW())
        FROM guest_credentials gc
        JOIN players p ON p.player_id = gc.linked_player_id
        WHERE gc.linked_player_id IS NOT NULL
        ORDER BY gc.linked_player_id, COALESCE(gc.linked_at, gc.updated_at, NOW()) ASC, gc.guest_id ASC
        ON CONFLICT DO NOTHING;

        INSERT INTO schema_migrations (migration_id)
        VALUES ('guest_migration_guard_v1_20260814')
        ON CONFLICT (migration_id) DO NOTHING;
      END IF;
    END
    $guest_migration_guard_backfill$;

    -- 90 günlük pasif guest temizliğinde bütün tabloyu taramak yerine önce unlinked + eski
    -- credential adaylarını ucuz biçimde daralt. Aktif guest timestamp'i en fazla haftada bir dokunulur.
    CREATE INDEX IF NOT EXISTS idx_guest_credentials_unlinked_activity
      ON guest_credentials (updated_at, guest_id)
      WHERE linked_player_id IS NULL;

    -- Oyunların kendileri dışında bütün sistem ortaktır. Oyun-bazlı normal skor, sonsuz skor
    -- ve oyun ilerlemesi bu tabloda game_key ile ayrılır; 10 oyun hakkı ve turnuva biletleri
    -- gibi gerçekten ortak kaynaklar player_progress içinde kalır.
    CREATE TABLE IF NOT EXISTS player_game_progress (
      player_id TEXT NOT NULL REFERENCES players(player_id) ON DELETE CASCADE,
      game_key TEXT NOT NULL,
      general_score BIGINT NOT NULL DEFAULT 20 CHECK (general_score >= 0),
      infinite_score BIGINT NOT NULL DEFAULT 0 CHECK (infinite_score >= 0),
      monthly_key TEXT NOT NULL DEFAULT '',
      monthly_general_score BIGINT NOT NULL DEFAULT 0 CHECK (monthly_general_score >= 0),
      monthly_infinite_score BIGINT NOT NULL DEFAULT 0 CHECK (monthly_infinite_score >= 0),
      infinite_run_score BIGINT NOT NULL DEFAULT 0 CHECK (infinite_run_score >= 0),
      infinite_next_stage INTEGER NOT NULL DEFAULT 1 CHECK (infinite_next_stage >= 1),
      tournament_stage INTEGER NOT NULL DEFAULT 1 CHECK (tournament_stage BETWEEN 1 AND 8),
      tournament_rights INTEGER NOT NULL DEFAULT 3 CHECK (tournament_rights BETWEEN 0 AND 3),
      tournament_bank BIGINT NOT NULL DEFAULT 0 CHECK (tournament_bank >= 0),
      tournament_completed BOOLEAN NOT NULL DEFAULT FALSE,
      tournament_entry_active BOOLEAN NOT NULL DEFAULT FALSE,
      hundred_active BOOLEAN NOT NULL DEFAULT FALSE,
      hundred_stage INTEGER NOT NULL DEFAULT 0 CHECK (hundred_stage BETWEEN 0 AND 12),
      two_player_finish_count INTEGER NOT NULL DEFAULT 0 CHECK (two_player_finish_count >= 0),
      two_player_finish_total_ms BIGINT NOT NULL DEFAULT 0 CHECK (two_player_finish_total_ms >= 0),
      two_player_score_count INTEGER NOT NULL DEFAULT 0 CHECK (two_player_score_count >= 0),
      two_player_score_total BIGINT NOT NULL DEFAULT 0 CHECK (two_player_score_total >= 0),
      bot_timing_game_count INTEGER NOT NULL DEFAULT 0 CHECK (bot_timing_game_count >= 0),
      has_played BOOLEAN NOT NULL DEFAULT FALSE,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (player_id, game_key)
    );

    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS general_score BIGINT NOT NULL DEFAULT 20 CHECK (general_score >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS infinite_score BIGINT NOT NULL DEFAULT 0 CHECK (infinite_score >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS monthly_key TEXT NOT NULL DEFAULT '';
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS monthly_general_score BIGINT NOT NULL DEFAULT 0 CHECK (monthly_general_score >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS monthly_infinite_score BIGINT NOT NULL DEFAULT 0 CHECK (monthly_infinite_score >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS infinite_run_score BIGINT NOT NULL DEFAULT 0 CHECK (infinite_run_score >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS infinite_next_stage INTEGER NOT NULL DEFAULT 1 CHECK (infinite_next_stage >= 1);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS tournament_stage INTEGER NOT NULL DEFAULT 1 CHECK (tournament_stage BETWEEN 1 AND 8);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS tournament_rights INTEGER NOT NULL DEFAULT 3 CHECK (tournament_rights BETWEEN 0 AND 3);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS tournament_bank BIGINT NOT NULL DEFAULT 0 CHECK (tournament_bank >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS tournament_completed BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS tournament_entry_active BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS hundred_active BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS hundred_stage INTEGER NOT NULL DEFAULT 0 CHECK (hundred_stage BETWEEN 0 AND 12);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS two_player_finish_count INTEGER NOT NULL DEFAULT 0 CHECK (two_player_finish_count >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS two_player_finish_total_ms BIGINT NOT NULL DEFAULT 0 CHECK (two_player_finish_total_ms >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS two_player_score_count INTEGER NOT NULL DEFAULT 0 CHECK (two_player_score_count >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS two_player_score_total BIGINT NOT NULL DEFAULT 0 CHECK (two_player_score_total >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS bot_timing_game_count INTEGER NOT NULL DEFAULT 0 CHECK (bot_timing_game_count >= 0);
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS has_played BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE player_game_progress ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

    ALTER TABLE player_game_progress ALTER COLUMN general_score TYPE BIGINT USING general_score::bigint;
    ALTER TABLE player_game_progress ALTER COLUMN general_score SET DEFAULT 20;
    ALTER TABLE player_game_progress ALTER COLUMN infinite_score TYPE BIGINT USING infinite_score::bigint;
    ALTER TABLE player_game_progress ALTER COLUMN monthly_general_score TYPE BIGINT USING monthly_general_score::bigint;
    ALTER TABLE player_game_progress ALTER COLUMN monthly_infinite_score TYPE BIGINT USING monthly_infinite_score::bigint;
    ALTER TABLE player_game_progress ALTER COLUMN infinite_run_score TYPE BIGINT USING infinite_run_score::bigint;
    ALTER TABLE player_game_progress ALTER COLUMN tournament_bank TYPE BIGINT USING tournament_bank::bigint;

    -- v8: Eski global skor ve player_progress içindeki eski oyun-bazlı alanları son kez
    -- target_number satırına taşı; ardından eski yapıları kaldır. Yeni kurulumlarda bu blok no-op'tur.
    DO $lazy_progress_cleanup_v8$
    BEGIN
      IF to_regclass('public.player_scores') IS NOT NULL THEN
        EXECUTE $legacy_score_sql$
          INSERT INTO player_game_progress (
            player_id, game_key, general_score, infinite_score,
            monthly_key, monthly_general_score, monthly_infinite_score, has_played, updated_at
          )
          SELECT player_id, 'target_number',
                 GREATEST(general_score, 20), infinite_score,
                 monthly_key, monthly_general_score, monthly_infinite_score,
                 (general_score <> 0 OR infinite_score > 0 OR monthly_general_score > 0 OR monthly_infinite_score > 0), NOW()
          FROM player_scores
          ON CONFLICT (player_id, game_key) DO UPDATE SET
            general_score = GREATEST(player_game_progress.general_score, EXCLUDED.general_score),
            infinite_score = GREATEST(player_game_progress.infinite_score, EXCLUDED.infinite_score),
            monthly_key = CASE WHEN EXCLUDED.monthly_key <> '' THEN EXCLUDED.monthly_key ELSE player_game_progress.monthly_key END,
            monthly_general_score = GREATEST(player_game_progress.monthly_general_score, EXCLUDED.monthly_general_score),
            monthly_infinite_score = GREATEST(player_game_progress.monthly_infinite_score, EXCLUDED.monthly_infinite_score),
            has_played = player_game_progress.has_played OR EXCLUDED.has_played,
            updated_at = NOW()
        $legacy_score_sql$;
      END IF;

      IF to_regclass('public.player_monthly_scores') IS NOT NULL THEN
        EXECUTE $legacy_month_sql$
          INSERT INTO player_game_progress (player_id, game_key, monthly_key, monthly_general_score, monthly_infinite_score, has_played, updated_at)
          SELECT player_id, 'target_number', month_key, general_score, infinite_score,
                 (general_score > 0 OR infinite_score > 0), NOW()
          FROM player_monthly_scores
          WHERE month_key = TO_CHAR(NOW() AT TIME ZONE 'UTC', 'YYYY-MM')
          ON CONFLICT (player_id, game_key) DO UPDATE SET
            monthly_key = EXCLUDED.monthly_key,
            monthly_general_score = GREATEST(player_game_progress.monthly_general_score, EXCLUDED.monthly_general_score),
            monthly_infinite_score = GREATEST(player_game_progress.monthly_infinite_score, EXCLUDED.monthly_infinite_score),
            has_played = player_game_progress.has_played OR EXCLUDED.has_played,
            updated_at = NOW()
        $legacy_month_sql$;
      END IF;

      IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='player_progress' AND column_name='infinite_run_score') THEN
        EXECUTE $legacy_progress_sql$
          INSERT INTO player_game_progress (
            player_id, game_key, infinite_run_score, infinite_next_stage,
            tournament_stage, tournament_rights, tournament_bank, tournament_completed, tournament_entry_active,
            hundred_active, hundred_stage, two_player_finish_count, two_player_finish_total_ms, has_played, updated_at
          )
          SELECT player_id, 'target_number', infinite_run_score, infinite_next_stage,
                 tournament_stage, tournament_rights, tournament_bank, tournament_completed, tournament_entry_active,
                 hundred_active, hundred_stage, two_player_finish_count, two_player_finish_total_ms,
                 (infinite_run_score > 0 OR infinite_next_stage > 1 OR tournament_stage > 1 OR tournament_bank > 0 OR
                  tournament_completed OR tournament_entry_active OR hundred_active OR hundred_stage > 0 OR two_player_finish_count > 0), NOW()
          FROM player_progress
          ON CONFLICT (player_id, game_key) DO UPDATE SET
            infinite_run_score = GREATEST(player_game_progress.infinite_run_score, EXCLUDED.infinite_run_score),
            infinite_next_stage = GREATEST(player_game_progress.infinite_next_stage, EXCLUDED.infinite_next_stage),
            tournament_stage = GREATEST(player_game_progress.tournament_stage, EXCLUDED.tournament_stage),
            tournament_rights = GREATEST(player_game_progress.tournament_rights, EXCLUDED.tournament_rights),
            tournament_bank = GREATEST(player_game_progress.tournament_bank, EXCLUDED.tournament_bank),
            tournament_completed = player_game_progress.tournament_completed OR EXCLUDED.tournament_completed,
            tournament_entry_active = player_game_progress.tournament_entry_active OR EXCLUDED.tournament_entry_active,
            hundred_active = player_game_progress.hundred_active OR EXCLUDED.hundred_active,
            hundred_stage = GREATEST(player_game_progress.hundred_stage, EXCLUDED.hundred_stage),
            two_player_finish_count = LEAST(player_game_progress.two_player_finish_count + EXCLUDED.two_player_finish_count, 2000000000),
            two_player_finish_total_ms = LEAST(player_game_progress.two_player_finish_total_ms + EXCLUDED.two_player_finish_total_ms, 9223372036854775807::bigint),
            has_played = player_game_progress.has_played OR EXCLUDED.has_played,
            updated_at = NOW()
        $legacy_progress_sql$;
      END IF;

      IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='player_progress' AND column_name='hundred_daily_base_used') THEN
        EXECUTE 'UPDATE player_progress SET hundred_daily_base_used_count = GREATEST(hundred_daily_base_used_count, CASE WHEN hundred_daily_base_used THEN 1 ELSE 0 END)';
      END IF;
    END
    $lazy_progress_cleanup_v8$;

    -- Eski 50 başlangıç puanıyla otomatik oluşturulmuş ve hiçbir gerçek ilerlemesi olmayan
    -- satırlar artık tutulmaz. Oyun ilk gerektiğinde 20 puanla tek satır olarak oluşturulur.
    UPDATE player_game_progress
    SET has_played = TRUE, updated_at = NOW()
    WHERE has_played = FALSE AND (
      general_score NOT IN (20, 50) OR infinite_score > 0 OR infinite_run_score > 0 OR infinite_next_stage > 1 OR
      tournament_stage > 1 OR tournament_bank > 0 OR tournament_completed OR tournament_entry_active OR
      hundred_active OR hundred_stage > 0 OR two_player_finish_count > 0 OR two_player_score_count > 0 OR bot_timing_game_count > 0
    );

    DELETE FROM player_game_progress
    WHERE has_played = FALSE
      AND general_score IN (20, 50)
      AND infinite_score = 0
      AND infinite_run_score = 0
      AND infinite_next_stage = 1
      AND tournament_stage = 1
      AND tournament_rights = 3
      AND tournament_bank = 0
      AND tournament_completed = FALSE
      AND tournament_entry_active = FALSE
      AND hundred_active = FALSE
      AND hundred_stage = 0
      AND two_player_finish_count = 0
      AND two_player_finish_total_ms = 0
      AND two_player_score_count = 0
      AND two_player_score_total = 0
      AND bot_timing_game_count = 0
      AND monthly_infinite_score = 0
      AND monthly_general_score IN (0, 20, 50);

    -- Artık kullanılmayan global/tekrarlı şema kalıntılarını kaldır.
    DROP TABLE IF EXISTS player_monthly_scores;
    DROP TABLE IF EXISTS player_scores;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS infinite_run_score;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS infinite_next_stage;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS tournament_stage;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS tournament_rights;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS tournament_bank;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS tournament_completed;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS tournament_entry_active;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS hundred_active;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS hundred_stage;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS hundred_daily_base_used;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS home_two_player_wins;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS two_player_finish_count;
    ALTER TABLE player_progress DROP COLUMN IF EXISTS two_player_finish_total_ms;
    ALTER TABLE player_game_progress DROP COLUMN IF EXISTS monthly_updated_at;
    ALTER TABLE player_game_progress DROP COLUMN IF EXISTS stats;

    CREATE INDEX IF NOT EXISTS idx_player_game_progress_game
      ON player_game_progress (game_key, player_id);

    -- 20 ayrı leaderboard fiziksel olarak tek tabloda tutulur. game_key öndeki kolon
    -- olduğu için her oyunun normal/sonsuz sıralaması kendi küçük indeks aralığını tarar.
    CREATE INDEX IF NOT EXISTS idx_player_game_progress_general_leaderboard
      ON player_game_progress (game_key, general_score DESC, player_id ASC)
      WHERE general_score > 0;
    CREATE INDEX IF NOT EXISTS idx_player_game_progress_infinite_leaderboard
      ON player_game_progress (game_key, infinite_score DESC, player_id ASC)
      WHERE infinite_score > 0;
    CREATE INDEX IF NOT EXISTS idx_player_game_progress_month_general_leaderboard
      ON player_game_progress (game_key, monthly_key, monthly_general_score DESC, player_id ASC)
      WHERE monthly_general_score > 0;
    CREATE INDEX IF NOT EXISTS idx_player_game_progress_month_infinite_leaderboard
      ON player_game_progress (game_key, monthly_key, monthly_infinite_score DESC, player_id ASC)
      WHERE monthly_infinite_score > 0;

    CREATE TABLE IF NOT EXISTS secure_game_challenges (
      challenge_id TEXT PRIMARY KEY,
      player_id TEXT NOT NULL REFERENCES players(player_id) ON DELETE CASCADE,
      mode TEXT NOT NULL,
      difficulty TEXT NOT NULL,
      stage INTEGER NOT NULL DEFAULT 1,
      puzzle JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      completed_at TIMESTAMPTZ,
      result JSONB
    );

    ALTER TABLE secure_game_challenges
      ADD COLUMN IF NOT EXISTS wager_points INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE secure_game_challenges
      ADD COLUMN IF NOT EXISTS game_key TEXT NOT NULL DEFAULT 'target_number';
    ALTER TABLE secure_game_challenges
      ADD COLUMN IF NOT EXISTS progress_state JSONB;

    -- Yeni görev mimarisi: geçmiş event taramak yerine oyuncu başına tek aggregate satır.
    CREATE TABLE IF NOT EXISTS player_task_state (
      player_id TEXT PRIMARY KEY REFERENCES players(player_id) ON DELETE CASCADE,
      daily_key TEXT NOT NULL DEFAULT '',
      daily_state JSONB NOT NULL DEFAULT '{}'::jsonb,
      weekly_key TEXT NOT NULL DEFAULT '',
      weekly_state JSONB NOT NULL DEFAULT '{}'::jsonb,
      monthly_key TEXT NOT NULL DEFAULT '',
      monthly_state JSONB NOT NULL DEFAULT '{}'::jsonb,
      game_totals JSONB NOT NULL DEFAULT '{}'::jsonb,
      recent_sources JSONB NOT NULL DEFAULT '[]'::jsonb,
      reward_game_key TEXT NOT NULL DEFAULT 'target_number',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE player_task_state
      ADD COLUMN IF NOT EXISTS recent_sources JSONB NOT NULL DEFAULT '[]'::jsonb;
    ALTER TABLE player_task_state
      ADD COLUMN IF NOT EXISTS reward_game_key TEXT NOT NULL DEFAULT 'target_number';

    CREATE INDEX IF NOT EXISTS idx_secure_challenges_player_active
      ON secure_game_challenges (player_id, mode, completed_at, expires_at);
    CREATE INDEX IF NOT EXISTS idx_secure_challenges_cleanup
      ON secure_game_challenges (completed_at, expires_at);

    -- Leaderboard eşitlik sırası artık ortak updated_at alanlarına bağlı değildir.
    -- Böylece bir skor türündeki hareket, başka bir skor tablosundaki eşitlik sırasını
    -- değiştirmez ve indeksler daha küçük / daha ucuz tutulur.
    DO $leaderboard_index_cleanup_v4$
    BEGIN
      IF NOT EXISTS (
        SELECT 1 FROM schema_migrations WHERE migration_id = 'leaderboard_index_cleanup_v4'
      ) THEN
        DROP INDEX IF EXISTS idx_player_scores_general;
        DROP INDEX IF EXISTS idx_player_scores_infinite;
        DROP INDEX IF EXISTS idx_monthly_scores_month_general;
        DROP INDEX IF EXISTS idx_monthly_scores_month_infinite;
        DROP INDEX IF EXISTS idx_player_scores_general_v2;
        DROP INDEX IF EXISTS idx_player_scores_infinite_v2;
        DROP INDEX IF EXISTS idx_player_scores_month_general_v3;
        DROP INDEX IF EXISTS idx_player_scores_month_infinite_v3;
        DROP INDEX IF EXISTS idx_players_country;
        INSERT INTO schema_migrations (migration_id)
        VALUES ('leaderboard_index_cleanup_v4')
        ON CONFLICT (migration_id) DO NOTHING;
      END IF;
    END
    $leaderboard_index_cleanup_v4$;

    -- v22: Skor tablosu artık player_game_progress üzerinden oyun-bazlıdır. Eski global
    -- sıralama indekslerini tutmak yalnız disk/RAM tüketirdi; deploy sırasında kaldır.
    DROP INDEX IF EXISTS idx_player_scores_general_v3;
    DROP INDEX IF EXISTS idx_player_scores_infinite_v3;
    DROP INDEX IF EXISTS idx_player_scores_month_general_v4;
    DROP INDEX IF EXISTS idx_player_scores_month_infinite_v4;

    CREATE INDEX IF NOT EXISTS idx_players_country_player_v2
      ON players (country, player_id);

    CREATE INDEX IF NOT EXISTS idx_players_username_lower
      ON players (LOWER(username));
  `);

  console.log("PostgreSQL leaderboard tabloları hazır.");
}

function currentMonthKey() {
  return new Date().toISOString().slice(0, 7);
}

/**
 * Yeni skor mimarisi: normal ve sonsuz skorlar oyuncu + oyun anahtarında tutulur.
 * Böylece 20 leaderboard tek player_game_progress tablosu ve game_key önekli indeksleri paylaşır.
 */
async function applyGameGeneralScoreDeltaInTransaction(
  client,
  playerId,
  gameKey,
  generalDelta = 0
) {
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const delta = Number(generalDelta || 0);
  if (!Number.isFinite(delta) || delta === 0) return baseGameKey;
  const monthKey = currentMonthKey();
  await client.query(
    `UPDATE player_game_progress
     SET general_score = LEAST(
           9223372036854775807::numeric,
           GREATEST(0::numeric, general_score::numeric + $3::numeric)
         )::bigint,
         monthly_general_score = CASE
           WHEN monthly_key = $4 THEN
             LEAST(
               9223372036854775807::numeric,
               GREATEST(0::numeric, monthly_general_score::numeric + $3::numeric)
             )::bigint
           ELSE LEAST(
             9223372036854775807::numeric,
             GREATEST(0::numeric, $3::numeric)
           )::bigint
         END,
         monthly_infinite_score = CASE
           WHEN monthly_key = $4 THEN monthly_infinite_score
           ELSE 0
         END,
         monthly_key = $4,
         updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2`,
    [playerId, baseGameKey, delta, monthKey]
  );
  return baseGameKey;
}

async function applyGameInfiniteHighScoreInTransaction(
  client,
  playerId,
  gameKey,
  infiniteHighScore
) {
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const highScore = safeScoreNumber(infiniteHighScore);
  const monthKey = currentMonthKey();
  await client.query(
    `UPDATE player_game_progress
     SET infinite_score = GREATEST(infinite_score, $3::bigint),
         monthly_infinite_score = CASE
           WHEN monthly_key = $4 THEN GREATEST(monthly_infinite_score, $3::bigint)
           ELSE $3::bigint
         END,
         monthly_general_score = CASE
           WHEN monthly_key = $4 THEN monthly_general_score
           ELSE 0
         END,
         monthly_key = $4,
         updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2`,
    [playerId, baseGameKey, highScore, monthKey]
  );
  return baseGameKey;
}

function infiniteDiamondMilestoneStep(gameKey) {
  const base = normalizeBaseGameKey(gameKey);
  if (base === "merge_5120") return 5;      // 3^5, 3^10, 3^15, ...
  if (base === "digit_attack") return 100;  // 100, 200, 300, ... dalga
  if (base === "digit_hunt") return 5000;   // 5000, 10000, ... skor
  return 10;                                 // 10, 20, 30, ... aşama
}

function infiniteDiamondMilestoneDelta(gameKey, oldHighValue, newHighValue) {
  const oldHigh = safeScoreNumber(oldHighValue, 0);
  const newHigh = safeScoreNumber(newHighValue, 0);
  if (newHigh <= oldHigh) return 0;
  const step = infiniteDiamondMilestoneStep(gameKey);
  const delta = Math.floor(newHigh / step) - Math.floor(oldHigh / step);
  return Math.max(0, Math.min(2_000_000_000, delta));
}

async function grantInfiniteMilestoneDiamondsInTransaction(client, playerId, gameKey, oldHighValue, newHighValue) {
  const diamondDelta = infiniteDiamondMilestoneDelta(gameKey, oldHighValue, newHighValue);
  if (diamondDelta <= 0) return 0;
  await client.query(
    `UPDATE player_progress
     SET diamond_balance = LEAST(diamond_balance + $2, 2000000000), updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, diamondDelta]
  );
  return diamondDelta;
}

function digitAttackReachedWave(challenge, evaluation) {
  if (challenge?.puzzle?.gameKey === "factor_blocks") return Math.max(0, Number(evaluation?.rows || 0));
  if (challenge?.puzzle?.gameKey === "target_range") return Math.max(0, Number(evaluation?.hits || 0));
  if (challenge?.puzzle?.gameKey === "number_route") return Math.max(0, Number(evaluation?.correct || 0));
  const rawReached = Math.max(0, Number(evaluation?.reachedWave ??
    (Number(evaluation?.correct || 0) + Number(evaluation?.mistakes || 0))));
  if (isEndlessDigitAttackPuzzle(challenge?.puzzle)) return rawReached;
  const encodedWaveCount = Array.isArray(challenge?.puzzle?.numbers)
    ? Math.floor(challenge.puzzle.numbers.length / DIGIT_ATTACK_WAVE_STRIDE)
    : 0;
  return Math.max(0, Math.min(rawReached, encodedWaveCount));
}

const TASK_DEFINITIONS = [
  { code: "login", title: "Oyuna giriş yap", baseTarget: 1, baseReward: 10 },
  { code: "multiplayer_play", title: "Çok oyunculu oyun oyna", baseTarget: 3, baseReward: 20 },
  { code: "multiplayer_win", title: "Çok oyunculu oyunu kazan", baseTarget: 1, baseReward: 20 },
  { code: "different_games", title: "Farklı oyunlar oyna", baseTarget: 2, baseReward: 10 },
  { code: "different_multiplayer_games", title: "Farklı çok oyunculu oyunlar oyna", baseTarget: 2, baseReward: 20 },
];
const TASK_PERIOD_CONFIG = {
  daily: { multiplier: 1, diamondReward: 2 },
  weekly: { multiplier: 7, diamondReward: 15 },
  monthly: { multiplier: 30, diamondReward: 60 },
};

function taskDisplayTitle(code, target, periodType) {
  switch (code) {
    case "login":
      return target === 1 ? "Oyuna giriş yap" : `${target} gün oyuna giriş yap`;
    case "multiplayer_play":
      return `${target} çok oyunculu oyun oyna`;
    case "multiplayer_win":
      return `${target} çok oyunculu oyun kazan`;
    case "different_games":
      return periodType === "daily"
        ? `${target} farklı oyun oyna`
        : `${target} oyun oyna`;
    case "different_multiplayer_games":
      return periodType === "daily"
        ? `${target} farklı çok oyunculu oyun oyna`
        : `${target} çok oyunculu oyun oyna`;
    default:
      return `${target} görev ilerlemesi`;
  }
}

function taskPeriodInfo(type, now = new Date()) {
  const current = new Date(now.getTime());
  let start;
  let end;
  let key;
  if (type === "weekly") {
    start = new Date(Date.UTC(current.getUTCFullYear(), current.getUTCMonth(), current.getUTCDate()));
    const day = start.getUTCDay() || 7;
    start.setUTCDate(start.getUTCDate() - day + 1);
    end = new Date(start.getTime());
    end.setUTCDate(end.getUTCDate() + 7);
    key = start.toISOString().slice(0, 10);
  } else if (type === "monthly") {
    start = new Date(Date.UTC(current.getUTCFullYear(), current.getUTCMonth(), 1));
    end = new Date(Date.UTC(current.getUTCFullYear(), current.getUTCMonth() + 1, 1));
    key = start.toISOString().slice(0, 7);
  } else {
    start = new Date(Date.UTC(current.getUTCFullYear(), current.getUTCMonth(), current.getUTCDate()));
    end = new Date(start.getTime());
    end.setUTCDate(end.getUTCDate() + 1);
    key = start.toISOString().slice(0, 10);
  }
  return { type, key, start, end };
}

function emptyTaskAggregatePeriod() {
  return {
    login: 0,
    games: 0,
    multiplayer: 0,
    wins: 0,
    gameCounts: {},
    multiplayerGameCounts: {},
    claimed: {},
  };
}

function safeTaskCountMap(value) {
  const source = value && typeof value === "object" && !Array.isArray(value) ? value : {};
  const out = {};
  for (const [key, raw] of Object.entries(source)) {
    const gameKey = safeText(key, "", 64);
    if (!gameKey) continue;
    const count = Math.max(0, Math.min(Number(raw || 0), 2_000_000_000));
    if (count > 0) out[gameKey] = count;
  }
  return out;
}

function safeTaskClaimMap(value) {
  const source = value && typeof value === "object" && !Array.isArray(value) ? value : {};
  const out = {};
  const allowedCodes = new Set([...TASK_DEFINITIONS.map((item) => item.code), "all_complete"]);
  for (const [rawCode, rawClaimed] of Object.entries(source)) {
    const code = safeText(rawCode, "", 64).toLowerCase();
    if (!code || !allowedCodes.has(code) || rawClaimed !== true) continue;
    out[code] = true;
  }
  return out;
}

function normalizeTaskAggregatePeriod(value) {
  const source = value && typeof value === "object" && !Array.isArray(value) ? value : {};
  return {
    login: Math.max(0, Number(source.login || 0)),
    games: Math.max(0, Number(source.games || 0)),
    multiplayer: Math.max(0, Number(source.multiplayer || 0)),
    wins: Math.max(0, Number(source.wins || 0)),
    gameCounts: safeTaskCountMap(source.gameCounts),
    multiplayerGameCounts: safeTaskCountMap(source.multiplayerGameCounts),
    claimed: safeTaskClaimMap(source.claimed),
  };
}

function incrementTaskMap(map, key) {
  if (!key) return;
  map[key] = Math.min(2_000_000_000, Math.max(0, Number(map[key] || 0)) + 1);
}

function taskSourceHash(value) {
  return crypto.createHash("sha256").update(String(value || "")).digest("hex").slice(0, 32);
}

const TASK_RECENT_SOURCE_LIMIT = 64;

function taskAggregateSkeleton(now = new Date()) {
  const daily = taskPeriodInfo("daily", now);
  const weekly = taskPeriodInfo("weekly", now);
  const monthly = taskPeriodInfo("monthly", now);
  return {
    dailyKey: daily.key,
    dailyState: emptyTaskAggregatePeriod(),
    weeklyKey: weekly.key,
    weeklyState: emptyTaskAggregatePeriod(),
    monthlyKey: monthly.key,
    monthlyState: emptyTaskAggregatePeriod(),
    gameTotals: {},
    recentSources: [],
    rewardGameKey: "target_number",
  };
}

function normalizeTaskAggregateRow(row, now = new Date()) {
  const base = taskAggregateSkeleton(now);
  if (!row) return base;
  return {
    dailyKey: row.daily_key === base.dailyKey ? base.dailyKey : base.dailyKey,
    dailyState: row.daily_key === base.dailyKey
      ? normalizeTaskAggregatePeriod(row.daily_state)
      : emptyTaskAggregatePeriod(),
    weeklyKey: row.weekly_key === base.weeklyKey ? base.weeklyKey : base.weeklyKey,
    weeklyState: row.weekly_key === base.weeklyKey
      ? normalizeTaskAggregatePeriod(row.weekly_state)
      : emptyTaskAggregatePeriod(),
    monthlyKey: row.monthly_key === base.monthlyKey ? base.monthlyKey : base.monthlyKey,
    monthlyState: row.monthly_key === base.monthlyKey
      ? normalizeTaskAggregatePeriod(row.monthly_state)
      : emptyTaskAggregatePeriod(),
    gameTotals: safeTaskCountMap(row.game_totals),
    recentSources: Array.isArray(row.recent_sources)
      ? row.recent_sources
          .map((item) => String(item || "").toLowerCase())
          .filter((item) => /^[a-f0-9]{32}$/.test(item))
          .slice(-TASK_RECENT_SOURCE_LIMIT)
      : [],
    rewardGameKey: safeTaskRewardGameKey(row.reward_game_key),
  };
}

function applyTaskEventToAggregatePeriod(periodState, event) {
  if (event.eventType === "login") {
    periodState.login = 1;
    return;
  }
  if (event.eventType !== "game") return;
  periodState.games = Math.min(2_000_000_000, periodState.games + 1);
  if (event.gameKey) incrementTaskMap(periodState.gameCounts, event.gameKey);
  if (event.multiplayer) {
    periodState.multiplayer = Math.min(2_000_000_000, periodState.multiplayer + 1);
    if (event.gameKey) incrementTaskMap(periodState.multiplayerGameCounts, event.gameKey);
    if (event.won) periodState.wins = Math.min(2_000_000_000, periodState.wins + 1);
  }
}

function applyTaskEventToAggregate(aggregate, event) {
  applyTaskEventToAggregatePeriod(aggregate.dailyState, event);
  applyTaskEventToAggregatePeriod(aggregate.weeklyState, event);
  applyTaskEventToAggregatePeriod(aggregate.monthlyState, event);
  if (event.eventType === "game" && event.gameKey) {
    incrementTaskMap(aggregate.gameTotals, event.gameKey);
  }
}

function aggregateLegacyTaskEvents(rows, now = new Date()) {
  const aggregate = taskAggregateSkeleton(now);
  const periods = {
    daily: taskPeriodInfo("daily", now),
    weekly: taskPeriodInfo("weekly", now),
    monthly: taskPeriodInfo("monthly", now),
  };
  for (const row of rows) {
    const sourceKey = String(row.source_key || "").slice(0, 180);
    if (sourceKey) aggregate.recentSources.push(taskSourceHash(sourceKey));
    const occurredAt = new Date(row.occurred_at).getTime();
    const event = {
      eventType: row.event_type,
      gameKey: row.game_key || null,
      multiplayer: row.multiplayer === true,
      won: row.won === true,
    };
    if (event.eventType === "game" && event.gameKey) {
      incrementTaskMap(aggregate.gameTotals, event.gameKey);
    }
    for (const [type, period] of Object.entries(periods)) {
      if (occurredAt < period.start.getTime() || occurredAt >= period.end.getTime()) continue;
      const target = type === "daily"
        ? aggregate.dailyState
        : type === "weekly" ? aggregate.weeklyState : aggregate.monthlyState;
      applyTaskEventToAggregatePeriod(target, event);
    }
  }
  aggregate.recentSources = [...new Set(aggregate.recentSources)].slice(-TASK_RECENT_SOURCE_LIMIT);
  return aggregate;
}

async function persistTaskAggregateState(
  client,
  playerId,
  aggregate,
  { writeGameTotals = true } = {}
) {
  const commonValues = [
    playerId,
    aggregate.dailyKey,
    JSON.stringify(aggregate.dailyState),
    aggregate.weeklyKey,
    JSON.stringify(aggregate.weeklyState),
    aggregate.monthlyKey,
    JSON.stringify(aggregate.monthlyState),
  ];

  if (!writeGameTotals) {
    // Login gibi game_totals'ı değiştirmeyen eventlerde büyük/uzun ömürlü JSONB alanını tekrar yazma.
    await client.query(
      `INSERT INTO player_task_state
         (player_id, daily_key, daily_state, weekly_key, weekly_state,
          monthly_key, monthly_state, game_totals, recent_sources, updated_at)
       VALUES ($1, $2, $3::jsonb, $4, $5::jsonb, $6, $7::jsonb, '{}'::jsonb, $8::jsonb, NOW())
       ON CONFLICT (player_id) DO UPDATE SET
         daily_key = EXCLUDED.daily_key,
         daily_state = EXCLUDED.daily_state,
         weekly_key = EXCLUDED.weekly_key,
         weekly_state = EXCLUDED.weekly_state,
         monthly_key = EXCLUDED.monthly_key,
         monthly_state = EXCLUDED.monthly_state,
         recent_sources = EXCLUDED.recent_sources,
         updated_at = NOW()`,
      [
        ...commonValues,
        JSON.stringify((aggregate.recentSources || []).slice(-TASK_RECENT_SOURCE_LIMIT)),
      ]
    );
    return;
  }

  await client.query(
    `INSERT INTO player_task_state
       (player_id, daily_key, daily_state, weekly_key, weekly_state,
        monthly_key, monthly_state, game_totals, recent_sources, updated_at)
     VALUES ($1, $2, $3::jsonb, $4, $5::jsonb, $6, $7::jsonb, $8::jsonb, $9::jsonb, NOW())
     ON CONFLICT (player_id) DO UPDATE SET
       daily_key = EXCLUDED.daily_key,
       daily_state = EXCLUDED.daily_state,
       weekly_key = EXCLUDED.weekly_key,
       weekly_state = EXCLUDED.weekly_state,
       monthly_key = EXCLUDED.monthly_key,
       monthly_state = EXCLUDED.monthly_state,
       game_totals = EXCLUDED.game_totals,
       recent_sources = EXCLUDED.recent_sources,
       updated_at = NOW()`,
    [
      ...commonValues,
      JSON.stringify(aggregate.gameTotals),
      JSON.stringify((aggregate.recentSources || []).slice(-TASK_RECENT_SOURCE_LIMIT)),
    ]
  );
}

async function readTaskAggregateState(client, playerId, now = new Date()) {
  const current = await client.query(
    `SELECT daily_key, daily_state, weekly_key, weekly_state,
            monthly_key, monthly_state, game_totals, recent_sources, reward_game_key
     FROM player_task_state
     WHERE player_id = $1`,
    [playerId]
  );
  if (current.rowCount > 0) return normalizeTaskAggregateRow(current.rows[0], now);
  // Yalnız ilk kullanım/migration durumunda kilitli oluşturma yoluna geç.
  return loadTaskAggregateStateForUpdate(client, playerId, now);
}

async function loadTaskAggregateStateForUpdate(
  client,
  playerId,
  now = new Date(),
  playerAlreadyEnsured = false
) {
  // requireAuth / socket kimlik doğrulaması oyuncu ana satırlarının varlığını garanti eder.
  // Burada her görev eventinde ayrıca ensure JOIN/SELECT gönderme.
  void playerAlreadyEnsured;
  let current = await client.query(
    `SELECT daily_key, daily_state, weekly_key, weekly_state,
            monthly_key, monthly_state, game_totals, recent_sources, reward_game_key
     FROM player_task_state
     WHERE player_id = $1
     FOR UPDATE`,
    [playerId]
  );
  if (current.rowCount > 0) {
    return normalizeTaskAggregateRow(current.rows[0], now);
  }

  // İlk aggregate satırı oluşturulurken aynı oyuncuya ait iki paralel istek veri kaybetmesin.
  await client.query(`SELECT pg_advisory_xact_lock(hashtext($1)::bigint)`, [`task:${playerId}`]);
  current = await client.query(
    `SELECT daily_key, daily_state, weekly_key, weekly_state,
            monthly_key, monthly_state, game_totals, recent_sources, reward_game_key
     FROM player_task_state
     WHERE player_id = $1
     FOR UPDATE`,
    [playerId]
  );
  if (current.rowCount > 0) {
    return normalizeTaskAggregateRow(current.rows[0], now);
  }

  // Legacy ham event tablosu startup migrasyonunda tek seferlik taşınıp kaldırılır.
  // Yeni oyuncuda doğrudan boş aggregate state oluştur.
  const aggregate = taskAggregateSkeleton(now);
  await persistTaskAggregateState(client, playerId, aggregate);
  return aggregate;
}

function taskPeriodTargetedMutationSql(baseExpression) {
  const base = `(${baseExpression})`;
  const gameCounts = `COALESCE(${base}->'gameCounts', '{}'::jsonb)`;
  const multiplayerGameCounts = `COALESCE(${base}->'multiplayerGameCounts', '{}'::jsonb)`;
  const claimed = `COALESCE(${base}->'claimed', '{}'::jsonb)`;
  return `jsonb_build_object(
    'login', CASE WHEN $6 = 'login' THEN 1 ELSE COALESCE((${base}->>'login')::bigint, 0) END,
    'games', LEAST(2000000000::bigint,
      COALESCE((${base}->>'games')::bigint, 0) + CASE WHEN $6 = 'game' THEN 1 ELSE 0 END),
    'multiplayer', LEAST(2000000000::bigint,
      COALESCE((${base}->>'multiplayer')::bigint, 0) + CASE WHEN $6 = 'game' AND $8 THEN 1 ELSE 0 END),
    'wins', LEAST(2000000000::bigint,
      COALESCE((${base}->>'wins')::bigint, 0) + CASE WHEN $6 = 'game' AND $8 AND $9 THEN 1 ELSE 0 END),
    'gameCounts', CASE
      WHEN $6 = 'game' AND $7 <> '' THEN jsonb_set(
        ${gameCounts}, ARRAY[$7],
        to_jsonb(LEAST(2000000000::bigint, COALESCE((${gameCounts}->>$7)::bigint, 0) + 1)), true)
      ELSE ${gameCounts}
    END,
    'multiplayerGameCounts', CASE
      WHEN $6 = 'game' AND $8 AND $7 <> '' THEN jsonb_set(
        ${multiplayerGameCounts}, ARRAY[$7],
        to_jsonb(LEAST(2000000000::bigint, COALESCE((${multiplayerGameCounts}->>$7)::bigint, 0) + 1)), true)
      ELSE ${multiplayerGameCounts}
    END,
    'claimed', ${claimed}
  )`;
}

async function recordTaskEventInTransaction(client, {
  playerId, sourceKey, eventType, gameKey = null, multiplayer = false, won = false,
  playerAlreadyEnsured = false,
}) {
  if (!playerId || !sourceKey) return false;
  // requireAuth / socket load oyuncu satırlarını zaten garanti ediyor. playerAlreadyEnsured
  // parametresi geriye dönük uyumluluk için tutuluyor; hot path'te ek ensure sorgusu yok.
  void playerAlreadyEnsured;

  const safeSourceKey = String(sourceKey).slice(0, 180);
  const sourceHash = taskSourceHash(safeSourceKey);
  const now = new Date();
  const normalizedGameKey = gameKey ? safeText(gameKey, '', 64) : '';
  const event = {
    eventType,
    gameKey: normalizedGameKey || null,
    multiplayer: multiplayer === true,
    won: won === true,
  };

  // İlk görev event'i için gereken başlangıç JSON'ları yalnız bir kez gönderilir. Mevcut oyuncuda
  // ON CONFLICT kolu tam JSONB payload'larını tekrar yazmak yerine yalnız değişen sayaç/path'leri
  // PostgreSQL içinde jsonb_set ile günceller. Böylece her oyun event'inde SELECT + büyük UPSERT yerine
  // tek SQL round-trip ve daha küçük istemci->PostgreSQL payload'ı kullanılır.
  const initial = taskAggregateSkeleton(now);
  applyTaskEventToAggregate(initial, event);
  initial.recentSources = [sourceHash];

  const dailyBase = `CASE WHEN player_task_state.daily_key = EXCLUDED.daily_key
    THEN player_task_state.daily_state ELSE '{}'::jsonb END`;
  const weeklyBase = `CASE WHEN player_task_state.weekly_key = EXCLUDED.weekly_key
    THEN player_task_state.weekly_state ELSE '{}'::jsonb END`;
  const monthlyBase = `CASE WHEN player_task_state.monthly_key = EXCLUDED.monthly_key
    THEN player_task_state.monthly_state ELSE '{}'::jsonb END`;

  const result = await client.query(
    `INSERT INTO player_task_state
       (player_id, daily_key, daily_state, weekly_key, weekly_state,
        monthly_key, monthly_state, game_totals, recent_sources, updated_at)
     VALUES ($1, $2, $10::jsonb, $3, $11::jsonb, $4, $12::jsonb, $13::jsonb, $14::jsonb, NOW())
     ON CONFLICT (player_id) DO UPDATE SET
       daily_key = EXCLUDED.daily_key,
       daily_state = ${taskPeriodTargetedMutationSql(dailyBase)},
       weekly_key = EXCLUDED.weekly_key,
       weekly_state = ${taskPeriodTargetedMutationSql(weeklyBase)},
       monthly_key = EXCLUDED.monthly_key,
       monthly_state = ${taskPeriodTargetedMutationSql(monthlyBase)},
       game_totals = CASE
         WHEN $6 = 'game' AND $7 <> '' THEN jsonb_set(
           COALESCE(player_task_state.game_totals, '{}'::jsonb), ARRAY[$7],
           to_jsonb(LEAST(
             2000000000::bigint,
             COALESCE((player_task_state.game_totals->>$7)::bigint, 0) + 1
           )), true
         )
         ELSE player_task_state.game_totals
       END,
       recent_sources = (
         CASE
           WHEN jsonb_array_length(COALESCE(player_task_state.recent_sources, '[]'::jsonb)) >= ${TASK_RECENT_SOURCE_LIMIT}
             THEN COALESCE(player_task_state.recent_sources, '[]'::jsonb) #- '{0}'
           ELSE COALESCE(player_task_state.recent_sources, '[]'::jsonb)
         END
       ) || jsonb_build_array($5::text),
       updated_at = NOW()
     WHERE NOT (COALESCE(player_task_state.recent_sources, '[]'::jsonb) ? $5)
     RETURNING daily_key, daily_state, weekly_key, weekly_state,
               monthly_key, monthly_state, game_totals, recent_sources, reward_game_key`,
    [
      playerId,
      initial.dailyKey,
      initial.weeklyKey,
      initial.monthlyKey,
      sourceHash,
      event.eventType,
      normalizedGameKey,
      event.multiplayer,
      event.won,
      JSON.stringify(initial.dailyState),
      JSON.stringify(initial.weeklyState),
      JSON.stringify(initial.monthlyState),
      JSON.stringify(initial.gameTotals),
      JSON.stringify(initial.recentSources),
    ]
  );

  if (result.rowCount > 0) {
    return normalizeTaskAggregateRow(result.rows[0], now);
  }
  // Aynı sourceKey ikinci kez geldiyse UPDATE bilinçli olarak yapılmaz. Bu nadir idempotency
  // yolunda mevcut aggregate yalnız bir kez okunur.
  return readTaskAggregateState(client, playerId, now);
}

async function recordTaskGameEvent(playerId, sourceKey, gameKey, multiplayer, won) {
  if (!pool || !playerId) return;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await recordTaskEventInTransaction(client, {
      playerId, sourceKey, eventType: "game", gameKey, multiplayer, won,
    });
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

function safeTaskRewardGameKey(value) {
  try {
    return normalizeBaseGameKey(value || "target_number");
  } catch (_) {
    return "target_number";
  }
}

function favoriteTaskGameKey(gameTotals) {
  return Object.entries(safeTaskCountMap(gameTotals))
    .sort((a, b) => Number(b[1]) - Number(a[1]) || String(a[0]).localeCompare(String(b[0])))[0]?.[0] || null;
}

async function buildTaskCenterStateFromAggregate(_client, _playerId, aggregate, now = new Date()) {
  const favoriteGameKey = favoriteTaskGameKey(aggregate.gameTotals);
  const periods = ["daily", "weekly", "monthly"].map((type) => taskPeriodInfo(type, now));

  const periodStates = periods.map((period) => {
    const config = TASK_PERIOD_CONFIG[period.type];
    const state = period.type === "daily"
      ? aggregate.dailyState
      : period.type === "weekly" ? aggregate.weeklyState : aggregate.monthlyState;
    const distinctGames = Object.keys(state.gameCounts).length;
    const distinctMultiplayerGames = Object.keys(state.multiplayerGameCounts).length;
    const favoritePlays = favoriteGameKey ? Number(state.gameCounts[favoriteGameKey] || 0) : 0;
    const favoriteMultiplayerPlays = favoriteGameKey
      ? Number(state.multiplayerGameCounts[favoriteGameKey] || 0) : 0;
    const nonFavoriteGames = Math.max(0, state.games - favoritePlays);
    const nonFavoriteMultiplayerGames = Math.max(0, state.multiplayer - favoriteMultiplayerPlays);
    const counts = {
      login: state.login,
      multiplayer_play: state.multiplayer,
      multiplayer_win: state.wins,
      different_games: period.type === "daily" ? distinctGames : state.games,
      different_multiplayer_games: period.type === "daily" ? distinctMultiplayerGames : state.multiplayer,
    };

    const tasks = TASK_DEFINITIONS.map((definition) => {
      const target = definition.baseTarget * config.multiplier;
      const isDiversity = definition.code === "different_games" || definition.code === "different_multiplayer_games";
      const secondaryTarget = isDiversity && period.type !== "daily" ? target / 2 : null;
      const secondaryProgress = definition.code === "different_games"
        ? nonFavoriteGames
        : definition.code === "different_multiplayer_games" ? nonFavoriteMultiplayerGames : null;
      const progress = counts[definition.code] || 0;
      const completed = progress >= target && (secondaryTarget === null || secondaryProgress >= secondaryTarget);
      return {
        code: definition.code,
        title: taskDisplayTitle(definition.code, target, period.type),
        rewardScore: definition.baseReward * config.multiplier,
        progress,
        target,
        secondaryProgress,
        secondaryTarget,
        secondaryLabel: secondaryTarget === null ? null : "Favori dışı",
        completed,
        claimed: state.claimed?.[definition.code] === true,
      };
    });
    const allComplete = tasks.every((task) => task.completed);
    return {
      type: period.type,
      periodKey: period.key,
      endsAtMillis: period.end.getTime(),
      favoriteGameKey,
      tasks,
      allComplete,
      masterRewardDiamonds: config.diamondReward,
      masterClaimed: state.claimed?.all_complete === true,
    };
  });

  return { serverNowMillis: now.getTime(), rewardGameKey: safeTaskRewardGameKey(aggregate.rewardGameKey), periods: periodStates };
}

async function readTaskCenterState(client, playerId, forUpdate = false) {
  const now = new Date();
  const aggregate = forUpdate
    ? await loadTaskAggregateStateForUpdate(client, playerId, now)
    : await readTaskAggregateState(client, playerId, now);
  return buildTaskCenterStateFromAggregate(client, playerId, aggregate, now);
}

async function readTaskCenterStateReadMostly(playerId) {
  const now = new Date();
  const current = await pool.query(
    `SELECT daily_key, daily_state, weekly_key, weekly_state,
            monthly_key, monthly_state, game_totals, recent_sources, reward_game_key
     FROM player_task_state
     WHERE player_id = $1`,
    [playerId]
  );
  if (current.rowCount > 0) {
    return buildTaskCenterStateFromAggregate(
      pool,
      playerId,
      normalizeTaskAggregateRow(current.rows[0], now),
      now
    );
  }

  // İlk kez görev merkezi açan oyuncuda yalnız bir kere kilitli aggregate satırı oluştur.
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const aggregate = await loadTaskAggregateStateForUpdate(client, playerId, now);
    const state = await buildTaskCenterStateFromAggregate(client, playerId, aggregate, now);
    await client.query('COMMIT');
    return state;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

function mergeTaskCountMaps(a, b) {
  const out = safeTaskCountMap(a);
  for (const [key, count] of Object.entries(safeTaskCountMap(b))) {
    out[key] = Math.min(2_000_000_000, Number(out[key] || 0) + Number(count || 0));
  }
  return out;
}

function mergeTaskAggregatePeriod(a, b) {
  const left = normalizeTaskAggregatePeriod(a);
  const right = normalizeTaskAggregatePeriod(b);
  return {
    login: Math.min(2_000_000_000, left.login + right.login),
    games: Math.min(2_000_000_000, left.games + right.games),
    multiplayer: Math.min(2_000_000_000, left.multiplayer + right.multiplayer),
    wins: Math.min(2_000_000_000, left.wins + right.wins),
    gameCounts: mergeTaskCountMaps(left.gameCounts, right.gameCounts),
    multiplayerGameCounts: mergeTaskCountMaps(left.multiplayerGameCounts, right.multiplayerGameCounts),
    claimed: { ...safeTaskClaimMap(left.claimed), ...safeTaskClaimMap(right.claimed) },
  };
}

async function mergeTaskAggregateStateForGuest(client, guestId, targetPlayerId) {
  const now = new Date();
  const guest = await loadTaskAggregateStateForUpdate(client, guestId, now);
  const target = await loadTaskAggregateStateForUpdate(client, targetPlayerId, now);
  const merged = {
    dailyKey: target.dailyKey,
    dailyState: mergeTaskAggregatePeriod(target.dailyState, guest.dailyState),
    weeklyKey: target.weeklyKey,
    weeklyState: mergeTaskAggregatePeriod(target.weeklyState, guest.weeklyState),
    monthlyKey: target.monthlyKey,
    monthlyState: mergeTaskAggregatePeriod(target.monthlyState, guest.monthlyState),
    gameTotals: mergeTaskCountMaps(target.gameTotals, guest.gameTotals),
    recentSources: [...new Set([...(target.recentSources || []), ...(guest.recentSources || [])])].slice(-TASK_RECENT_SOURCE_LIMIT),
  };
  await persistTaskAggregateState(client, targetPlayerId, merged);
  const mergedRewardGameKey = target.rewardGameKey !== "target_number"
    ? safeTaskRewardGameKey(target.rewardGameKey)
    : safeTaskRewardGameKey(guest.rewardGameKey);
  await client.query(
    `UPDATE player_task_state SET reward_game_key = $2, updated_at = NOW() WHERE player_id = $1`,
    [targetPlayerId, mergedRewardGameKey]
  );
}


async function claimTaskRewardInTransaction(client, playerId, periodType, taskCode) {
  const type = TASK_PERIOD_CONFIG[periodType] ? periodType : "daily";
  const period = taskPeriodInfo(type);
  const taskCenter = await readTaskCenterState(client, playerId, true);
  const periodState = taskCenter.periods.find((item) => item.type === type);
  const isMaster = taskCode === "all_complete";
  const task = periodState?.tasks.find((item) => item.code === taskCode);
  if ((!isMaster && (!task || !task.completed)) || (isMaster && !periodState?.allComplete)) {
    const error = new Error("Bu görev henüz tamamlanmadı.");
    error.statusCode = 409;
    error.publicCode = "TASK_NOT_COMPLETE";
    throw error;
  }

  const alreadyClaimed = isMaster ? periodState?.masterClaimed === true : task?.claimed === true;
  if (alreadyClaimed) return taskCenter;

  const rewardScore = isMaster ? 0 : task.rewardScore;
  const rewardDiamonds = isMaster ? periodState.masterRewardDiamonds : 0;
  const stateColumn = type === "daily" ? "daily_state" : type === "weekly" ? "weekly_state" : "monthly_state";
  const keyColumn = type === "daily" ? "daily_key" : type === "weekly" ? "weekly_key" : "monthly_key";

  // player_task_state satırı yukarıdaki FOR UPDATE ile zaten kilitli. Claim idempotency'sini ayrı bir
  // tarihsel tablo/INSERT yerine aynı aggregate JSON içinde tut; böylece claim SELECT/INSERT/cleanup yoktur.
  const marked = await client.query(
    `UPDATE player_task_state
     SET ${stateColumn} = jsonb_set(
           COALESCE(${stateColumn}, '{}'::jsonb),
           '{claimed}',
           COALESCE(${stateColumn}->'claimed', '{}'::jsonb) || jsonb_build_object($3::text, TRUE),
           true
         ),
         updated_at = NOW()
     WHERE player_id = $1
       AND ${keyColumn} = $2
       AND NOT (COALESCE(${stateColumn}->'claimed', '{}'::jsonb) ? $3)
     RETURNING player_id`,
    [playerId, period.key, taskCode]
  );

  if (marked.rowCount === 0) return taskCenter;

  const rewardGameKey = safeTaskRewardGameKey(taskCenter.rewardGameKey);
  if (rewardScore > 0) await applyGameGeneralScoreDeltaInTransaction(client, playerId, rewardGameKey, rewardScore);
  if (rewardDiamonds > 0) {
    await client.query(
      `UPDATE player_progress SET diamond_balance = LEAST(diamond_balance + $2, 2000000000), updated_at = NOW()
       WHERE player_id = $1`,
      [playerId, rewardDiamonds]
    );
  }

  return {
    ...taskCenter,
    periods: taskCenter.periods.map((item) => {
      if (item.type !== type) return item;
      if (isMaster) return { ...item, masterClaimed: true };
      return {
        ...item,
        tasks: item.tasks.map((entry) =>
          entry.code === taskCode ? { ...entry, claimed: true } : entry
        ),
      };
    }),
  };
}

async function updateTaskRewardGameInTransaction(client, playerId, requestedGameKey) {
  const rewardGameKey = normalizeBaseGameKey(requestedGameKey);
  await ensureAuthenticatedPlayer(client, playerId);
  await ensurePlayerGameProgress(client, playerId, rewardGameKey);
  await loadTaskAggregateStateForUpdate(client, playerId, new Date(), true);
  await client.query(
    `UPDATE player_task_state
     SET reward_game_key = $2, updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, rewardGameKey]
  );
  const aggregate = await readTaskAggregateState(client, playerId, new Date());
  return buildTaskCenterStateFromAggregate(client, playerId, aggregate, new Date());
}

function timestampMillis(value) {
  if (!value) return 0;
  const millis = new Date(value).getTime();
  return Number.isFinite(millis) ? millis : 0;
}

function safeText(value, fallback, maxLength) {
  const text = String(value || fallback || "").trim();
  return (text || fallback || "").slice(0, maxLength);
}

function safeLeaderboardPlayerId(value) {
  return safeText(value, "", 96)
    .replace(/[^a-zA-Z0-9_.:-]/g, "")
    .slice(0, 96);
}

function safeUsername(value) {
  const username = safeText(value, "Oyuncu", 20).replace(/\s+/g, "");
  return username || "Oyuncu";
}

function validateRequestedUsername(value) {
  const raw = String(value ?? "");
  if (raw !== raw.trim() || raw.length < 3 || raw.length > 20) {
    return "Kullanıcı adı 3-20 karakter olmalı ve başında/sonunda boşluk bulunmamalı.";
  }
  if (!/^[\p{L}\p{N}][\p{L}\p{N}._-]*$/u.test(raw)) {
    return "Kullanıcı adı harf veya rakamla başlamalı; yalnızca harf, rakam, ., _ ve - içerebilir.";
  }
  return null;
}

function safeCountry(value) {
  return (
    safeText(value, "TR", 3)
      .toUpperCase()
      .replace(/[^A-Z]/g, "")
      .slice(0, 3) || "TR"
  );
}

function safeScore(value) {
  return safeScoreNumber(value);
}

function safeDelta(value) {
  const number = Number(value || 0);

  if (!Number.isFinite(number)) return 0;

  return Math.max(
    0,
    Math.min(
      Math.floor(number),
      Number(process.env.MAX_SCORE_DELTA || 100_000)
    )
  );
}

function safeSignedDelta(value) {
  const number = Number(value || 0);
  const maxDelta = Number(
    process.env.MAX_SCORE_DELTA || 100_000
  );

  if (!Number.isFinite(number)) return 0;

  return Math.max(
    -maxDelta,
    Math.min(Math.trunc(number), maxDelta)
  );
}

function requireDatabase(res) {
  if (!pool) {
    res.status(503).json({
      ok: false,
      message: "DATABASE_URL tanımlı değil.",
    });

    return false;
  }

  return true;
}

function usernameTakenError() {
  const error = new Error("Bu kullanıcı adı zaten alınmış.");
  error.statusCode = 409;
  error.publicCode = "USERNAME_TAKEN";
  return error;
}

function sendLeaderboardError(
  res,
  error,
  fallbackMessage,
  logLabel
) {
  const statusCode = Number(error.statusCode || 500);
  const isPublicError =
    statusCode >= 400 && statusCode < 500;

  if (!isPublicError) {
    console.error(logLabel, {
      message: error.message,
      code: error.code,
      detail: error.detail,
      stack: error.stack,
    });
  }

  res.status(isPublicError ? statusCode : 500).json({
    ok: false,
    code: error.publicCode,
    message: isPublicError
      ? error.message
      : fallbackMessage,
  });
}

/**
 * Kullanıcı adı yalnızca kullanıcı adı kaydetme/değiştirme sırasında sahiplenilir./**
 * Kullanıcı adı yalnızca kullanıcı adı kaydetme/değiştirme sırasında sahiplenilir.
 *
 * Güvenlik: kullanıcı adı hesap sahipliğinin kanıtı değildir. Bu nedenle eski local_ satırlar
 * artık yalnız aynı kullanıcı adına sahip diye otomatik olarak pg_ hesabına taşınmaz.
 */
async function claimOrCreatePlayer(
  client,
  playerId,
  username,
  country
) {
  await client.query(
    "SELECT pg_advisory_xact_lock(hashtext(LOWER($1::text)))",
    [username]
  );

  const ownersResult = await client.query(
    `SELECT player_id
     FROM players
     WHERE LOWER(username) = LOWER($1)
       AND player_id <> $2
     ORDER BY created_at ASC
     FOR UPDATE`,
    [username, playerId]
  );

  // local_ dahil başka bir oyuncunun aynı adı kullanması halinde migration yapılmaz.
  // Eski hesap aktarımı gerekiyorsa ayrıca sahiplik kanıtlı, tek kullanımlık migration akışı kurulmalıdır.
  if (ownersResult.rowCount > 0) {
    throw usernameTakenError();
  }

  await client.query(
    `INSERT INTO players (
       player_id,
       username,
       country,
       updated_at
     )
     VALUES ($1, $2, $3, NOW())
     ON CONFLICT (player_id)
     DO UPDATE SET
       username = EXCLUDED.username,
       country = EXCLUDED.country,
       updated_at = NOW()`,
    [playerId, username, country]
  );

}

/**
 * Skor isteği mevcut oyuncunun kullanıcı adını tekrar sahiplenmez.
 *
 * Böylece geçici/eski kullanıcı adı verisi skor güncellemesini
 * 409 hatasıyla durduramaz.
 *
 * Oyuncu kimliği henüz sunucuda yoksa normal ilk kayıt yapılır.
 * Kullanıcı adına bakarak legacy hesap birleştirmesi yapılmaz.
 */
async function ensurePlayerForScore(
  client,
  playerId,
  username,
  country
) {
  const existingResult = await client.query(
    `SELECT player_id
     FROM players
     WHERE player_id = $1
     FOR UPDATE`,
    [playerId]
  );

  if (existingResult.rowCount > 0) {
    await client.query(
      `UPDATE players
       SET
         country = $2,
         updated_at = NOW()
       WHERE player_id = $1`,
      [playerId, country]
    );

    return;
  }

  await claimOrCreatePlayer(
    client,
    playerId,
    username,
    country
  );
}


function secureDifficulty(_value) {
  // İstemciden eski Medium/Hard değeri gelse bile bütün yeni oyunlar tek seviyededir.
  return "Standard";
}

function shuffled(values) {
  const result = [...values];
  for (let i = result.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(0, i + 1);
    [result[i], result[j]] = [result[j], result[i]];
  }
  return result;
}

function permutations(values) {
  if (values.length <= 1) return [values];
  const out = [];
  values.forEach((value, index) => {
    const rest = values.slice(0, index).concat(values.slice(index + 1));
    permutations(rest).forEach((tail) => out.push([value, ...tail]));
  });
  const seen = new Set();
  return out.filter((item) => {
    const key = item.join(",");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function operatorOrders(operators, count) {
  if (count <= 0) return [[]];
  const out = [];
  operators.forEach((operator) => {
    operatorOrders(operators, count - 1).forEach((tail) => out.push([operator, ...tail]));
  });
  return out;
}

function evaluateExpression(orderedNumbers, operators) {
  if (!Array.isArray(orderedNumbers) || orderedNumbers.length === 0 || operators.length !== orderedNumbers.length - 1) return null;
  const additiveNumbers = [Number(orderedNumbers[0])];
  const additiveOperators = [];
  for (let index = 0; index < operators.length; index += 1) {
    const operator = operators[index];
    const nextNumber = Number(orderedNumbers[index + 1]);
    if (!Number.isFinite(nextNumber)) return null;
    if (operator === "×") additiveNumbers[additiveNumbers.length - 1] *= nextNumber;
    else if (operator === "÷") {
      if (Math.abs(nextNumber) < 0.0001) return null;
      additiveNumbers[additiveNumbers.length - 1] /= nextNumber;
    } else if (operator === "+" || operator === "−") {
      additiveOperators.push(operator);
      additiveNumbers.push(nextNumber);
    } else return null;
  }
  let result = additiveNumbers[0];
  additiveOperators.forEach((operator, index) => {
    result = operator === "+" ? result + additiveNumbers[index + 1] : result - additiveNumbers[index + 1];
  });
  return Number.isFinite(result) ? result : null;
}

function buildAddSubtractOnlyTargets(numbers) {
  const targets = new Set();
  permutations(numbers).forEach((order) => {
    operatorOrders(["+", "−"], numbers.length - 1).forEach((ops) => {
      const value = evaluateExpression(order, ops);
      if (value !== null && Math.abs(value - Math.round(value)) < 0.0001) targets.add(Math.round(value));
    });
  });
  return targets;
}

function buildSolvableTarget(numbers, minTarget, maxTarget, requireMultiplyOrDivide) {
  const allOperators = ["+", "−", "×", "÷"];
  const forbidden = requireMultiplyOrDivide ? buildAddSubtractOnlyTargets(numbers) : new Set();
  const numberOrders = shuffled(permutations(numbers));
  const opOrders = shuffled(operatorOrders(allOperators, numbers.length - 1));
  for (const order of numberOrders) {
    for (const ops of opOrders) {
      if (requireMultiplyOrDivide && !ops.some((op) => op === "×" || op === "÷")) continue;
      const result = evaluateExpression(order, ops);
      if (result === null) continue;
      const rounded = Math.round(result);
      if (Math.abs(result - rounded) < 0.0001 && rounded >= minTarget && rounded <= maxTarget && !forbidden.has(rounded)) return rounded;
    }
  }
  return null;
}

const GAME_DEFINITIONS = Object.freeze({
  train_load: Object.freeze({key:"train_load",displayName:"YÜK TRENLERİ",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[80, 200],tenThousand:[40, 120],hundredThousand:[16, 60],million:[4, 60]}),infiniteDifficultyForStage:()=>"Standard"}),
  gear_balance: Object.freeze({key:"gear_balance",displayName:"DİŞLİ DENGESİ",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[80, 200],tenThousand:[40, 120],hundredThousand:[16, 60],million:[3, 50]}),infiniteDifficultyForStage:()=>"Standard"}),
  pipe_flow: Object.freeze({key:"pipe_flow",displayName:"SU BORULARI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[80, 200],tenThousand:[40, 90],hundredThousand:[20, 70],million:[4, 40]}),infiniteDifficultyForStage:()=>"Standard"}),
  circuit_resistance: Object.freeze({key:"circuit_resistance",displayName:"ELEKTRİK DEVRELERİ",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[80, 180],tenThousand:[50, 110],hundredThousand:[24, 70],million:[4, 50]}),infiniteDifficultyForStage:()=>"Standard"}),
  rectangle_fit: Object.freeze({key:"rectangle_fit",displayName:"DÖRTGEN SIĞDIRMA",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 200],tenThousand:[60, 150],hundredThousand:[40, 120],million:[10, 80]}),infiniteDifficultyForStage:()=>"Standard"}),
  team_ranking: Object.freeze({key:"team_ranking",displayName:"PUAN SIRALAMASI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 180],tenThousand:[60, 130],hundredThousand:[30, 100],million:[12, 75]}),infiniteDifficultyForStage:()=>"Standard"}),
  knot_solver: Object.freeze({key:"knot_solver",displayName:"DÜĞÜM ÇÖZME",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 180],tenThousand:[60, 130],hundredThousand:[30, 90],million:[15, 70]}),infiniteDifficultyForStage:()=>"Standard"}),
  mine_field: Object.freeze({key:"mine_field",displayName:"SAYI MAYIN TARLASI",roundDurationMs:600000,hundredStageDurationMs:600000,botFirstFiveTimingSeconds:[480, 600],botUnder1000TimingSeconds:[150, 400],botScoreTimingSeconds:Object.freeze({thousand:[100, 360],tenThousand:[80, 300],hundredThousand:[40, 240],million:[20, 190]}),infiniteDifficultyForStage:()=>"Standard"}),
  star_constellation: Object.freeze({key:"star_constellation",displayName:"TAKIM YILDIZLARI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[120, 200],botScoreTimingSeconds:Object.freeze({thousand:[80, 160],tenThousand:[60, 130],hundredThousand:[30, 110],million:[10, 70]}),infiniteDifficultyForStage:()=>"Standard"}),
  solution_bottles: Object.freeze({key:"solution_bottles",displayName:"ÇÖZELTİ DENGESİ",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 200],tenThousand:[50, 150],hundredThousand:[20, 90],million:[5, 60]}),infiniteDifficultyForStage:()=>"Standard"}),
  balance_bar: Object.freeze({key:"balance_bar",displayName:"DENGE ÇUBUĞU",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[120, 200],tenThousand:[70, 150],hundredThousand:[30, 100],million:[16, 80]}),infiniteDifficultyForStage:()=>"Standard"}),
  digit_shift: Object.freeze({key:"digit_shift",displayName:"SAYI KAYDIRMA",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[80, 150],tenThousand:[50, 120],hundredThousand:[16, 90],million:[6, 50]}),infiniteDifficultyForStage:()=>"Standard"}),
  degree_links: Object.freeze({key:"degree_links",displayName:"BAĞLANTI SAYILARI",roundDurationMs:900000,hundredStageDurationMs:900000,botFirstFiveTimingSeconds:[720, 900],botUnder1000TimingSeconds:[600, 900],botScoreTimingSeconds:Object.freeze({thousand:[300, 600],tenThousand:[90, 450],hundredThousand:[60, 300],million:[30, 240]}),infiniteDifficultyForStage:()=>"Standard"}),
  remainder_hunt: Object.freeze({key:"remainder_hunt",displayName:"KALAN AVI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[120, 200],tenThousand:[80, 150],hundredThousand:[30, 120],million:[6, 80]}),infiniteDifficultyForStage:()=>"Standard"}),
  elevator_route: Object.freeze({key:"elevator_route",displayName:"ASANSÖR",roundDurationMs:600000,hundredStageDurationMs:600000,botFirstFiveTimingSeconds:[480, 600],botUnder1000TimingSeconds:[400, 600],botScoreTimingSeconds:Object.freeze({thousand:[150, 450],tenThousand:[60, 360],hundredThousand:[20, 150],million:[10, 80]}),infiniteDifficultyForStage:()=>"Standard"}),
  operation_order: Object.freeze({key:"operation_order",displayName:"HAMLE SIRASI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 200],tenThousand:[60, 150],hundredThousand:[24, 100],million:[6, 70]}),infiniteDifficultyForStage:()=>"Standard"}),
  slitherlink: Object.freeze({key:"slitherlink",displayName:"SLITHERLINK",roundDurationMs:1200000,hundredStageDurationMs:1200000,botFirstFiveTimingSeconds:[960, 1200],botUnder1000TimingSeconds:[960, 1200],botScoreTimingSeconds:Object.freeze({thousand:[500, 1000],tenThousand:[400, 800],hundredThousand:[240, 660],million:[60, 500]}),infiniteDifficultyForStage:()=>"Standard"}),
  kenken: Object.freeze({key:"kenken",displayName:"KENKEN",roundDurationMs:900000,hundredStageDurationMs:900000,botFirstFiveTimingSeconds:[720, 900],botUnder1000TimingSeconds:[500, 800],botScoreTimingSeconds:Object.freeze({thousand:[400, 700],tenThousand:[200, 500],hundredThousand:[120, 400],million:[60, 270]}),infiniteDifficultyForStage:()=>"Standard"}),
  binairo: Object.freeze({key:"binairo",displayName:"BINAIRO",roundDurationMs:600000,hundredStageDurationMs:600000,botFirstFiveTimingSeconds:[480, 600],botUnder1000TimingSeconds:[450, 600],botScoreTimingSeconds:Object.freeze({thousand:[200, 450],tenThousand:[120, 360],hundredThousand:[60, 300],million:[40, 240]}),infiniteDifficultyForStage:()=>"Standard"}),
  battery_fill: Object.freeze({key:"battery_fill",displayName:"BATARYA BULMACASI",roundDurationMs:600000,hundredStageDurationMs:600000,botFirstFiveTimingSeconds:[500, 600],botUnder1000TimingSeconds:[400, 600],botScoreTimingSeconds:Object.freeze({thousand:[250, 400],tenThousand:[180, 300],hundredThousand:[90, 270],million:[30, 180]}),infiniteDifficultyForStage:()=>"Standard"}),
  kakuro: Object.freeze({key:"kakuro",displayName:"KAKURO",roundDurationMs:900000,hundredStageDurationMs:900000,botFirstFiveTimingSeconds:[720, 900],botUnder1000TimingSeconds:[700, 900],botScoreTimingSeconds:Object.freeze({thousand:[400, 700],tenThousand:[300, 550],hundredThousand:[150, 400],million:[60, 300]}),infiniteDifficultyForStage:()=>"Standard"}),
  masyu: Object.freeze({key:"masyu",displayName:"MASYU",roundDurationMs:900000,hundredStageDurationMs:900000,botFirstFiveTimingSeconds:[720, 900],botUnder1000TimingSeconds:[700, 900],botScoreTimingSeconds:Object.freeze({thousand:[400, 700],tenThousand:[200, 500],hundredThousand:[80, 300],million:[30, 180]}),infiniteDifficultyForStage:()=>"Standard"}),
  hidato_arrow: Object.freeze({key:"hidato_arrow",displayName:"YÖN BULMACASI",roundDurationMs:600000,hundredStageDurationMs:600000,botFirstFiveTimingSeconds:[480, 600],botUnder1000TimingSeconds:[450, 600],botScoreTimingSeconds:Object.freeze({thousand:[240, 450],tenThousand:[160, 360],hundredThousand:[80, 300],million:[24, 240]}),infiniteDifficultyForStage:()=>"Standard"}),
  factor_blocks: Object.freeze({key:"factor_blocks",displayName:"ÇARPAN BLOKLARI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[290, 300],botUnder1000TimingSeconds:[270, 300],botScoreTimingSeconds:Object.freeze({thousand:[160, 240],tenThousand:[100, 180],hundredThousand:[70, 140],million:[40, 100]}),infiniteDifficultyForStage:()=>"Standard"}),
  slant: Object.freeze({key:"slant",displayName:"SLANT",roundDurationMs:600000,hundredStageDurationMs:600000,botFirstFiveTimingSeconds:[480, 600],botUnder1000TimingSeconds:[450, 600],botScoreTimingSeconds:Object.freeze({thousand:[300, 450],tenThousand:[120, 360],hundredThousand:[80, 300],million:[20, 240]}),infiniteDifficultyForStage:()=>"Standard"}),
  nearest_square: Object.freeze({key:"nearest_square",displayName:"EN YAKIN KARE",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[240, 300],botScoreTimingSeconds:Object.freeze({thousand:[120, 220],tenThousand:[60, 180],hundredThousand:[24, 100],million:[8, 50]}),infiniteDifficultyForStage:()=>"Standard"}),
  strip_slide: Object.freeze({key:"strip_slide",displayName:"ŞERİT KAYDIRMA",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 200],tenThousand:[70, 150],hundredThousand:[40, 90],million:[4, 60]}),infiniteDifficultyForStage:()=>"Standard"}),
  target_range: Object.freeze({key:"target_range",displayName:"HEDEF ARALIK",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[210, 210],botUnder1000TimingSeconds:[200, 210],botScoreTimingSeconds:Object.freeze({thousand:[130, 190],tenThousand:[100, 160],hundredThousand:[80, 130],million:[30, 80]}),infiniteDifficultyForStage:()=>"Standard"}),
  cross_sum: Object.freeze({key:"cross_sum",displayName:"ÇAPRAZ TOPLAM",roundDurationMs:600000,hundredStageDurationMs:600000,botFirstFiveTimingSeconds:[500, 600],botUnder1000TimingSeconds:[450, 600],botScoreTimingSeconds:Object.freeze({thousand:[200, 450],tenThousand:[120, 300],hundredThousand:[60, 180],million:[25, 120]}),infiniteDifficultyForStage:()=>"Standard"}),
  compass_turn: Object.freeze({key:"compass_turn",displayName:"PUSULA YÖNÜ",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[120, 200],tenThousand:[60, 150],hundredThousand:[16, 100],million:[6, 60]}),infiniteDifficultyForStage:()=>"Standard"}),
  zero_rows: Object.freeze({key:"zero_rows",displayName:"SIFIR TOPLAM",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 200],tenThousand:[60, 140],hundredThousand:[24, 110],million:[8, 80]}),infiniteDifficultyForStage:()=>"Standard"}),
  barter_chain: Object.freeze({key:"barter_chain",displayName:"TAKAS ZİNCİRİ",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 200],tenThousand:[60, 120],hundredThousand:[20, 100],million:[6, 60]}),infiniteDifficultyForStage:()=>"Standard"}),
  fuel_route: Object.freeze({key:"fuel_route",displayName:"YAKIT ROTASI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[100, 200],tenThousand:[70, 120],hundredThousand:[25, 90],million:[8, 70]}),infiniteDifficultyForStage:()=>"Standard"}),
  symmetry_sum: Object.freeze({key:"symmetry_sum",displayName:"SİMETRİ TOPLAM",roundDurationMs:600000,hundredStageDurationMs:600000,botFirstFiveTimingSeconds:[450, 600],botUnder1000TimingSeconds:[400, 600],botScoreTimingSeconds:Object.freeze({thousand:[120, 400],tenThousand:[80, 240],hundredThousand:[40, 180],million:[20, 100]}),infiniteDifficultyForStage:()=>"Standard"}),
  gem_regions: Object.freeze({key:"gem_regions",displayName:"KRİSTAL BÖLGELER",roundDurationMs:900000,hundredStageDurationMs:900000,botFirstFiveTimingSeconds:[720, 900],botUnder1000TimingSeconds:[600, 900],botScoreTimingSeconds:Object.freeze({thousand:[300, 600],tenThousand:[120, 480],hundredThousand:[40, 300],million:[30, 180]}),infiniteDifficultyForStage:()=>"Standard"}),
  clock_math: Object.freeze({key:"clock_math",displayName:"SAAT İŞLEMLERİ",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[120, 200],botScoreTimingSeconds:Object.freeze({thousand:[80, 160],tenThousand:[40, 130],hundredThousand:[20, 80],million:[5, 60]}),infiniteDifficultyForStage:()=>"Standard"}),
  total_profit: Object.freeze({key:"total_profit",displayName:"TOPLAM KÂR",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240,300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[60, 200],tenThousand:[36, 120],hundredThousand:[12, 60],million:[3, 40]}),infiniteDifficultyForStage:()=>"Standard"}),
  password_hunt: Object.freeze({key:"password_hunt",displayName:"ŞİFRE AVI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240,300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[80, 200],tenThousand:[30, 140],hundredThousand:[8, 50],million:[8, 50]}),infiniteDifficultyForStage:()=>"Standard"}),
  prime_balloons: Object.freeze({key:"prime_balloons",displayName:"ASAL SAYI BALONLARI",roundDurationMs:300000,hundredStageDurationMs:300000,botFirstFiveTimingSeconds:[240,300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[60, 200],tenThousand:[40, 140],hundredThousand:[24, 90],million:[8, 60]}),infiniteDifficultyForStage:()=>"Standard"}),
  peak_route: Object.freeze({key:"peak_route",displayName:"ZİRVE ROTASI",roundDurationMs:600000,hundredStageDurationMs:90000,botFirstFiveTimingSeconds:[500, 600],botUnder1000TimingSeconds:[450, 600],botScoreTimingSeconds:Object.freeze({thousand:[100, 400],tenThousand:[40, 120],hundredThousand:[24, 90],million:[11, 60]}),infiniteDifficultyForStage:()=>"Standard"}),
  zero_balance: Object.freeze({key:"zero_balance",displayName:"SIFIR DENGESİ",roundDurationMs:600000,hundredStageDurationMs:90000,botFirstFiveTimingSeconds:[500, 600],botUnder1000TimingSeconds:[480, 600],botScoreTimingSeconds:Object.freeze({thousand:[120, 450],tenThousand:[60, 390],hundredThousand:[45, 270],million:[35, 180]}),infiniteDifficultyForStage:()=>"Standard"}),
  number_machine: Object.freeze({key:"number_machine",displayName:"SAYI MAKİNESİ",roundDurationMs:300000,hundredStageDurationMs:90000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[80, 200],tenThousand:[30, 110],hundredThousand:[12, 70],million:[6, 50]}),infiniteDifficultyForStage:()=>"Standard"}),
  shape_logic: Object.freeze({key:"shape_logic",displayName:"ŞEKİL MANTIĞI",roundDurationMs:300000,hundredStageDurationMs:90000,botFirstFiveTimingSeconds:[240, 300],botUnder1000TimingSeconds:[200, 300],botScoreTimingSeconds:Object.freeze({thousand:[80, 200],tenThousand:[20, 90],hundredThousand:[10, 60],million:[4, 48]}),infiniteDifficultyForStage:()=>"Standard"}),
  coordinate_route: Object.freeze({key:"coordinate_route", displayName:"KOORDİNAT ROTASI", roundDurationMs:300_000,hundredStageDurationMs:90_000,botFirstFiveTimingSeconds:[240,300],botUnder1000TimingSeconds:[200,300],botScoreTimingSeconds:Object.freeze({million:[10,65],hundredThousand:[30,75],tenThousand:[50,100],thousand:[120,200]}),infiniteDifficultyForStage:()=>"Standard"}),
  fixed_chain: Object.freeze({key:"fixed_chain", displayName:"İŞLEM ZİNCİRİ", roundDurationMs:300_000,hundredStageDurationMs:90_000,botScoreTimingSeconds:Object.freeze({million70:[4,24],million30:[4,40],hundredThousand:[6,36],tenThousand:[8,48],thousand:[16,120]}),infiniteDifficultyForStage:()=>"Standard"}),
  water_balance: Object.freeze({key:"water_balance", displayName:"SU DENGESİ", roundDurationMs:300_000,hundredStageDurationMs:90_000,botFirstFiveTimingSeconds:[240,300],botUnder1000TimingSeconds:[200,300],botScoreTimingSeconds:Object.freeze({million:[5,40],hundredThousand:[16,120],tenThousand:[30,150],thousand:[80,200]}),infiniteDifficultyForStage:()=>"Standard"}),
  speed_race: Object.freeze({key:"speed_race", displayName:"HIZ YARIŞI", roundDurationMs:300_000,hundredStageDurationMs:90_000,botFirstFiveTimingSeconds:[240,300],botUnder1000TimingSeconds:[200,300],botScoreTimingSeconds:Object.freeze({million:[3,37],hundredThousand:[6,80],tenThousand:[30,120],thousand:[80,180]}),infiniteDifficultyForStage:()=>"Standard"}),
  target_number: Object.freeze({
    key: "target_number",
    displayName: "HEDEF SAYIYI BUL",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [4, 24], million30: [4, 40],
      hundredThousand: [6, 36], tenThousand: [8, 48], thousand: [16, 120],
    }),
    infiniteDifficultyForStage: (stage) => Number(stage || 1) <= 5 ? "Medium" : "Hard",
  }),
  equal_sum: Object.freeze({
    key: "equal_sum",
    displayName: "EŞİT TOPLAM",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [12, 40], million30: [12, 60],
      hundredThousand: [15, 60], tenThousand: [30, 90], thousand: [48, 180],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  total_equals: Object.freeze({
    key: "total_equals",
    displayName: "ARİTMETİK",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [12, 40], million30: [12, 60],
      hundredThousand: [15, 50], tenThousand: [30, 90], thousand: [60, 120],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  ratio_proportion: Object.freeze({
    key: "ratio_proportion",
    displayName: "ORAN ORANTI",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [4, 27], million30: [7, 35],
      hundredThousand: [7, 45], tenThousand: [15, 80], thousand: [60, 120],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  total_match: Object.freeze({
    key: "total_match",
    displayName: "TOPLAM EŞLEŞTİR",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [40, 90], million30: [50, 100],
      hundredThousand: [60, 110], tenThousand: [80, 150], thousand: [100, 200],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  triple_balance: Object.freeze({
    key: "triple_balance",
    displayName: "DÖRTLÜ DENGE",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [12, 60], million30: [20, 60],
      hundredThousand: [24, 80], tenThousand: [30, 120], thousand: [60, 120],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  sort_order: Object.freeze({
    key: "sort_order",
    displayName: "SIRALA",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [12, 60], million30: [12, 80],
      hundredThousand: [18, 90], tenThousand: [24, 120], thousand: [60, 150],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  dual_pyramid: Object.freeze({
    key: "dual_pyramid",
    displayName: "İKİLİ PİRAMİT",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [30, 120], million30: [50, 150],
      hundredThousand: [40, 150], tenThousand: [40, 180], thousand: [60, 200],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  number_route: Object.freeze({key:"number_route", displayName:"SAYI ROTASI", roundDurationMs:305_000, hundredStageDurationMs:305_000, infiniteDifficultyForStage:()=>"Standard"}),
  sets: Object.freeze({
    key: "sets", displayName: "KÜMELER", roundDurationMs: 300_000, hundredStageDurationMs: 90_000,
    botFirstFiveTimingSeconds: Object.freeze([240,300]), botUnder1000TimingSeconds: Object.freeze([200,300]),
    botScoreTimingSeconds: Object.freeze({million:[6,50],hundredThousand:[12,70],tenThousand:[20,100],thousand:[50,150]}),
    infiniteDifficultyForStage: () => "Standard",
  }),
  operation_match: Object.freeze({
    key: "operation_match", displayName: "İŞLEMLERİ EŞLEŞTİR",
    roundDurationMs: 300_000, hundredStageDurationMs: 90_000,
    botFirstFiveTimingSeconds: Object.freeze([240, 300]),
    botUnder1000TimingSeconds: Object.freeze([200, 300]),
    botScoreTimingSeconds: Object.freeze({ million: [6, 50], hundredThousand: [12, 60], tenThousand: [15, 90], thousand: [20, 150] }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  animal_value: Object.freeze({
    key: "animal_value",
    displayName: "HAYVANLARIN DEĞERİNİ BUL",
    roundDurationMs: 300_000,
    hundredStageDurationMs: 90_000,
    botFirstFiveTimingSeconds: Object.freeze([240, 300]),
    botUnder1000TimingSeconds: Object.freeze([200, 300]),
    botScoreTimingSeconds: Object.freeze({ million: [4, 40], hundredThousand: [6, 50], tenThousand: [12, 120], thousand: [20, 180] }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  wrong_numbers: Object.freeze({
    key: "wrong_numbers",
    displayName: "YANLIŞ SAYILARI BUL",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [6, 30], million30: [10, 36],
      hundredThousand: [8, 45], tenThousand: [10, 80], thousand: [20, 90],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  digit_hunt: Object.freeze({
    key: "digit_hunt",
    displayName: "RAKAM AVI",
    roundDurationMs: 10 * 60 * 1000,
    hundredStageDurationMs: 10 * 60 * 1000,
    // Rakam Avı ikili/turnuvada skor yarışı değil, sonlu 240 taş akışını ilk tamamlayan yarışıdır.
    // İlk 5 bot oyununda puan bandı yok sayılır ve bot 480-600 saniyede bitirir.
    // 6. bot oyunundan itibaren lig/difficulty/ortalama bitirişten bağımsız olarak yalnız authoritative ilgili oyun puanına bakılır.
    botFirstFiveTimingSeconds: Object.freeze([480, 600]),
    botUnder1000TimingSeconds: Object.freeze([300, 600]),
    botScoreTimingSeconds: Object.freeze({
      million: [100, 140],
      hundredThousand: [110, 170],
      tenThousand: [130, 200],
      thousand: [160, 280],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  next_number: Object.freeze({
    key: "next_number",
    displayName: "SONRAKİ SAYI",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [3, 15], million30: [5, 15],
      hundredThousand: [5, 20], tenThousand: [10, 50], thousand: [16, 80],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  equation_hunt: Object.freeze({
    key: "equation_hunt",
    displayName: "DENKLEM AVI",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [12, 40], million30: [12, 50],
      hundredThousand: [16, 50], tenThousand: [20, 70], thousand: [30, 90],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  shortest_path: Object.freeze({
    key: "shortest_path",
    displayName: "EN KISA YOL",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [5, 30], million30: [10, 40],
      hundredThousand: [10, 40], tenThousand: [15, 60], thousand: [20, 90],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  digit_attack: Object.freeze({
    key: "digit_attack",
    displayName: "RAKAM SALDIRISI",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 2 * 60 * 1000,
    // Turnuva/legacy profilini değiştirmeden, normal ikili oyunda kullanıcı puanına göre
    // istenen kesin bantlar ilk bot maçından itibaren kullanılır.
    twoPlayerBotUnder1000TimingSeconds: Object.freeze([120, 300]),
    twoPlayerBotScoreTimingSeconds: Object.freeze({
      million: [30, 50],
      hundredThousand: [40, 65],
      tenThousand: [50, 80],
      thousand: [60, 120],
    }),
    botScoreTimingSeconds: Object.freeze({
      million70: [30, 60], million30: [40, 70],
      hundredThousand: [40, 80], tenThousand: [50, 100], thousand: [60, 150],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  consecutive: Object.freeze({
    key: "consecutive",
    displayName: "ARDIŞIK",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [20, 70], million30: [30, 80],
      hundredThousand: [30, 90], tenThousand: [40, 120], thousand: [60, 150],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  merge_5120: Object.freeze({
    key: "merge_5120",
    displayName: "729",
    roundDurationMs: 10 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    // 729 ikili/turnuvada skor yarışı değil, 729 taşına ilk ulaşan yarışıdır.
    // İlk 5 bot oyununda puan bandı yok sayılır ve bot 480-600 saniyede bitirir.
    // 6. bot oyunundan itibaren lig/difficulty/ortalama bitirişten bağımsız olarak yalnız authoritative ilgili oyun puanına bakılır.
    botFirstFiveTimingSeconds: Object.freeze([480, 600]),
    botUnder1000TimingSeconds: Object.freeze([350, 600]),
    botScoreTimingSeconds: Object.freeze({
      million: [105, 190],
      hundredThousand: [120, 240],
      tenThousand: [130, 280],
      thousand: [160, 350],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  number_puzzle: Object.freeze({
    key: "number_puzzle",
    displayName: "SAYI BULMACASI",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [25, 70], million30: [35, 80],
      hundredThousand: [30, 80], tenThousand: [40, 90], thousand: [60, 120],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  sudoku: Object.freeze({
    key: "sudoku",
    displayName: "SUDOKU",
    roundDurationMs: 10 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botFirstFiveTimingSeconds: Object.freeze([480, 600]),
    botUnder1000TimingSeconds: Object.freeze([360, 600]),
    botScoreTimingSeconds: Object.freeze({
      million: [40, 125],
      hundredThousand: [60, 180], tenThousand: [80, 300], thousand: [100, 360],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  nonogram: Object.freeze({
    key: "nonogram",
    displayName: "NONOGRAM",
    roundDurationMs: 10 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botFirstFiveTimingSeconds: Object.freeze([480, 600]),
    botUnder1000TimingSeconds: Object.freeze([360, 600]),
    botScoreTimingSeconds: Object.freeze({
      million: [13, 35],
      hundredThousand: [16, 45], tenThousand: [20, 60], thousand: [30, 120],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
  result_find: Object.freeze({
    key: "result_find",
    displayName: "SONUCU BUL",
    roundDurationMs: 5 * 60 * 1000,
    hundredStageDurationMs: 90 * 1000,
    botScoreTimingSeconds: Object.freeze({
      million70: [4, 24], million30: [4, 40],
      hundredThousand: [6, 36], tenThousand: [8, 48], thousand: [16, 96],
    }),
    infiniteDifficultyForStage: () => "Standard",
  }),
});

function unsupportedGameError(value) {
  const raw = String(value ?? "").trim().slice(0, 96);
  const error = new Error(`Desteklenmeyen oyun anahtarı: ${raw || "(boş)"}`);
  error.statusCode = 400;
  error.publicCode = "UNSUPPORTED_GAME";
  return error;
}

function normalizeBaseGameKey(value) {
  // Eski istemciler gameKey göndermiyorsa Hedef Sayıyı Bul geriye dönük varsayılan olmaya devam eder.
  // Fakat açıkça gönderilmiş bilinmeyen bir anahtar ASLA target_number'a sessizce çevrilmez.
  const raw = String(value ?? "").trim();
  const cleaned = (raw || "target_number").toLowerCase().slice(0, 96);
  const withoutStage = cleaned.replace(/_stage_\d+$/, "");
  const base = withoutStage.replace(/_(?:tournament|hundred)$/, "");
  if (!Object.prototype.hasOwnProperty.call(GAME_DEFINITIONS, base)) throw unsupportedGameError(raw || base);
  return base;
}

function gameDefinition(value) {
  return GAME_DEFINITIONS[normalizeBaseGameKey(value)];
}

function gameModeKey(value, mode) {
  const base = normalizeBaseGameKey(value);
  if (mode === "tournament") return `${base}_tournament`;
  if (mode === "hundred") return `${base}_hundred`;
  return base;
}

// HTTP tarafında gameKey taşıyan bütün oyun isteklerini handler'a girmeden önce doğrula.
// Böylece yeni Android oyunu Render'a eklenmeyi unutursa yanlışlıkla Hedef Sayıyı Bul verisine yazılmaz.
app.use((req, res, next) => {
  const path = String(req.path || "").toLowerCase().replace(/\/+$/, "");
  if (!path.startsWith("/game") && path !== "/player/state") return next();
  const candidates = [req.body?.gameKey, req.query?.gameKey];
  for (const candidate of candidates) {
    if (candidate === undefined || candidate === null || String(candidate).trim() === "") continue;
    try {
      normalizeBaseGameKey(candidate);
    } catch (error) {
      res.status(error.statusCode || 400).json({
        ok: false,
        code: error.publicCode || "UNSUPPORTED_GAME",
        message: error.message || "Desteklenmeyen oyun.",
        serverBuildId: SERVER_BUILD_ID,
      });
      return;
    }
  }
  next();
});

function lineHasFourDistinctValues(values) {
  return Array.isArray(values) && values.length === 4 && new Set(values.map(Number)).size === 4;
}

function generateEqualSumSolution(target) {
  const maxCell = Math.max(6, target - 3);
  for (let attempt = 0; attempt < 30000; attempt += 1) {
    const grid = Array.from({ length: 4 }, () => Array(4).fill(0));
    let firstNineSum = 0;
    let failed = false;
    for (let row = 0; row < 3 && !failed; row += 1) {
      for (let col = 0; col < 3; col += 1) {
        // Merkez hücreleri hedefin yaklaşık dörtte biri çevresinde tutmak,
        // türetilen son satır/sütunda pozitif sayı bulma olasılığını yükseltir.
        const upper = Math.max(2, Math.min(maxCell, Math.floor(target * 0.55)));
        grid[row][col] = secureRandomInt(1, upper + 1);
        firstNineSum += grid[row][col];
      }
      const last = target - grid[row][0] - grid[row][1] - grid[row][2];
      if (last <= 0 || last > maxCell) failed = true;
      else grid[row][3] = last;
    }
    if (failed) continue;
    for (let col = 0; col < 3; col += 1) {
      const last = target - grid[0][col] - grid[1][col] - grid[2][col];
      if (last <= 0 || last > maxCell) { failed = true; break; }
      grid[3][col] = last;
    }
    if (failed) continue;
    grid[3][3] = target - grid[3][0] - grid[3][1] - grid[3][2];
    if (grid[3][3] <= 0 || grid[3][3] > maxCell) continue;
    if (grid[0][3] + grid[1][3] + grid[2][3] + grid[3][3] !== target) continue;

    const lines = [];
    for (let row = 0; row < 4; row += 1) lines.push([...grid[row]]);
    for (let col = 0; col < 4; col += 1) lines.push(grid.map((row) => row[col]));
    if (!lines.every((line) => line.reduce((a, b) => a + b, 0) === target && lineHasFourDistinctValues(line))) continue;
    // Kullanıcının istediği gibi iki satır/sütun tamamen aynı sıralı dörtlü olmasın.
    const signatures = lines.map((line) => line.join(","));
    if (new Set(signatures).size !== signatures.length) continue;
    return grid.flat();
  }
  return null;
}

function chooseEqualSumInitialIndices() {
  for (let attempt = 0; attempt < 2000; attempt += 1) {
    const selected = shuffled(Array.from({ length: 16 }, (_, index) => index)).slice(0, 8);
    const rowCounts = [0, 0, 0, 0];
    const colCounts = [0, 0, 0, 0];
    for (const index of selected) {
      rowCounts[Math.floor(index / 4)] += 1;
      colCounts[index % 4] += 1;
    }
    if (rowCounts.every((count) => count <= 3) && colCounts.every((count) => count <= 3)) return selected;
  }
  return [0, 1, 4, 6, 9, 11, 14, 15];
}

function generateEqualSumPuzzle(maxTargetInclusive = 50) {
  const safeMaxTarget = Math.max(12, Math.min(50, Math.floor(Number(maxTargetInclusive || 50))));
  for (let targetAttempt = 0; targetAttempt < 120; targetAttempt += 1) {
    const target = secureRandomInt(12, safeMaxTarget + 1);
    const solution = generateEqualSumSolution(target);
    if (!solution) continue;
    const fixedIndices = new Set(chooseEqualSumInitialIndices());
    const initialGrid = solution.map((value, index) => fixedIndices.has(index) ? value : null);
    const numbers = shuffled(solution.filter((_, index) => !fixedIndices.has(index)));
    if (numbers.length !== 8 || initialGrid.filter((value) => value !== null).length !== 8) continue;
    return {
      gameKey: "equal_sum",
      difficulty: "Standard",
      target,
      numbers,
      initialGrid,
    };
  }
  // Çok düşük hedeflerde rastgele üretim olağan dışı biçimde başarısız olursa
  // güvenli aralıkta yeniden üret; hard-coded çözüm göndermek yerine üretimi tekrar deneriz.
  const target = 34;
  const base = [
    16, 2, 3, 13,
    5, 11, 10, 8,
    9, 7, 6, 12,
    4, 14, 15, 1,
  ];
  const fixedIndices = new Set(chooseEqualSumInitialIndices());
  return {
    gameKey: "equal_sum",
    difficulty: "Standard",
    target,
    numbers: shuffled(base.filter((_, index) => !fixedIndices.has(index))),
    initialGrid: base.map((value, index) => fixedIndices.has(index) ? value : null),
  };
}

const ARITHMETIC_GROUP_COUNT = 3;
const ARITHMETIC_SLOTS_PER_GROUP = 3;
const ARITHMETIC_SLOT_COUNT = 9;
const ARITHMETIC_TARGET_MIN = 11;
const ARITHMETIC_TARGET_MAX = 25;

function arithmeticPuzzleParts(puzzle) {
  const target = Number(puzzle?.target);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  if (numbers.length !== 12 || initialGrid.length !== ARITHMETIC_SLOT_COUNT) return null;
  const targets = numbers.slice(0, 3);
  const values = numbers.slice(3);
  if (!targets.every((v) => Number.isInteger(v) && v >= ARITHMETIC_TARGET_MIN && v <= ARITHMETIC_TARGET_MAX)) return null;
  if (new Set(targets).size !== 3 || target !== targets[0]) return null;
  if (!values.every((v) => Number.isInteger(v) && v > 0 && v <= 75)) return null;
  if (initialGrid.filter((v) => v !== null && v !== undefined).length !== 3) return null;

  const remaining = [...values];
  for (const raw of initialGrid) {
    if (raw === null || raw === undefined) continue;
    const value = Number(raw);
    const idx = remaining.indexOf(value);
    if (idx < 0) return null;
    remaining.splice(idx, 1);
  }

  for (let group = 0; group < 3; group += 1) {
    const groupValues = values.slice(group * 3, group * 3 + 3);
    if (new Set(groupValues).size !== 3) return null;
    if (groupValues.reduce((a, b) => a + b, 0) !== targets[group] * 3) return null;
    const fixed = initialGrid.slice(group * 3, group * 3 + 3).filter((v) => v !== null && v !== undefined).map(Number);
    if (fixed.length !== 1 || !groupValues.includes(fixed[0])) return null;
  }
  return { targets, values, initialGrid };
}

function makeArithmeticTriple(target) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const a = secureRandomInt(1, Math.min(9, target - 1) + 1);
    const b = secureRandomInt(1, Math.min(9, target - 1) + 1);
    const triple = [target - a, target + b, target + a - b];
    if (triple.every((v) => Number.isInteger(v) && v > 0 && v <= 75) && new Set(triple).size === 3) {
      return shuffled(triple);
    }
  }
  return [target - 3, target, target + 3];
}

function generateTotalEqualsPuzzle() {
  const targets = shuffled(Array.from({ length: 15 }, (_, i) => i + ARITHMETIC_TARGET_MIN)).slice(0, 3);
  const groups = targets.map((target) => makeArithmeticTriple(target));
  const values = groups.flat();
  const initialGrid = Array(9).fill(null);
  for (let group = 0; group < 3; group += 1) {
    const local = secureRandomInt(0, 3);
    const slot = group * 3 + local;
    initialGrid[slot] = groups[group][local];
  }
  const puzzle = {
    gameKey: "total_equals",
    difficulty: "Standard",
    target: targets[0],
    numbers: [...targets, ...values],
    initialGrid,
  };
  if (!arithmeticPuzzleParts(puzzle)) throw new Error("Aritmetik bulmacası üretilemedi.");
  return puzzle;
}

function normalizeArithmeticSlots(answer = {}) {
  const raw = Array.isArray(answer?.slots) ? answer.slots :
    (Array.isArray(answer?.numberSlots) ? answer.numberSlots : null);
  if (!raw || raw.length !== 9) return null;
  const slots = raw.map((value) => Number(value));
  return slots.every(Number.isInteger) ? slots : null;
}

function validateTotalEqualsChallengeAnswer(puzzle, answer = {}) {
  const parsed = arithmeticPuzzleParts(puzzle);
  const slots = normalizeArithmeticSlots(answer);
  if (!parsed || !slots) return false;

  const expected = [...parsed.values].sort((a, b) => a - b);
  const actual = [...slots].sort((a, b) => a - b);
  if (!expected.every((value, index) => value === actual[index])) return false;

  for (let i = 0; i < 9; i += 1) {
    const fixed = parsed.initialGrid[i];
    if (fixed !== null && fixed !== undefined && slots[i] !== Number(fixed)) return false;
  }
  for (let group = 0; group < 3; group += 1) {
    const values = slots.slice(group * 3, group * 3 + 3);
    if (new Set(values).size !== 3) return false;
    if (values.reduce((a, b) => a + b, 0) !== parsed.targets[group] * 3) return false;
  }
  return true;
}

const NEXT_NUMBER_MIN_VALUE = 0;
const NEXT_NUMBER_MAX_VALUE = 99;
const NEXT_NUMBER_MIN_FIXED_OFFSET = 1;
const NEXT_NUMBER_MAX_FIXED_OFFSET = 5;

// Sabit olmayan y yalnızca bu altı desen olabilir ve yalnızca "sayı × x ± y"
// kurallarında kullanılır. Böylece 1-4-7, 2-5-8, 7-5-3 gibi başka
// aritmetik diziler üretilemez. "(sayı ± y) × x" kurallarında ise y her
// dört geçişte de sabittir. Sabit y değeri bütün kural türlerinde 1..5'tir.
const NEXT_NUMBER_VARIABLE_OFFSET_SERIES = Object.freeze([
  Object.freeze([1, 2, 3, 4]),
  Object.freeze([4, 3, 2, 1]),
  Object.freeze([2, 4, 6, 8]),
  Object.freeze([8, 6, 4, 2]),
  Object.freeze([3, 6, 9, 12]),
  Object.freeze([12, 9, 6, 3]),
]);

function nextNumberStep(value, multiplier, offset, ruleType) {
  switch (ruleType) {
    case "multiply_plus": return value * multiplier + offset;
    case "multiply_minus": return value * multiplier - offset;
    case "plus_then_multiply": return (value + offset) * multiplier;
    case "minus_then_multiply": return (value - offset) * multiplier;
    default: return Number.NaN;
  }
}

function generateNextNumberOffsetSeries(ruleType) {
  // Önce y eklenip/çıkarılıp sonra çarpılan kurallarda değişken y YOKTUR.
  // Örn. (sayı + 3) × 2 ise sonraki üç geçiş de yine +3 kullanır.
  const mustUseFixedOffset =
    ruleType === "plus_then_multiply" || ruleType === "minus_then_multiply";

  const useFixedOffset = mustUseFixedOffset || secureRandomInt(0, 2) === 0;
  if (useFixedOffset) {
    const offset = secureRandomInt(
      NEXT_NUMBER_MIN_FIXED_OFFSET,
      NEXT_NUMBER_MAX_FIXED_OFFSET + 1
    );
    return [offset, offset, offset, offset];
  }

  // Değişken y yalnızca sayı × x + y / sayı × x - y kurallarında kullanılır.
  const pattern = NEXT_NUMBER_VARIABLE_OFFSET_SERIES[
    secureRandomInt(0, NEXT_NUMBER_VARIABLE_OFFSET_SERIES.length)
  ];
  return [...pattern];
}

function generateNextNumberPuzzle() {
  const ruleTypes = ["multiply_plus", "multiply_minus", "plus_then_multiply", "minus_then_multiply"];

  for (let attempt = 0; attempt < 7000; attempt += 1) {
    const multiplier = secureRandomInt(2, 13); // x = 2..12; x her zaman en az 2.
    const ruleType = ruleTypes[secureRandomInt(0, ruleTypes.length)];
    const offsets = generateNextNumberOffsetSeries(ruleType);
    const first = secureRandomInt(1, 21);
    const sequence = [first];

    for (let index = 0; index < 4; index += 1) {
      const next = nextNumberStep(sequence[sequence.length - 1], multiplier, offsets[index], ruleType);
      if (!Number.isInteger(next) || next <= 0 || next > NEXT_NUMBER_MAX_VALUE) break;
      sequence.push(next);
    }

    if (sequence.length !== 5) continue;
    if (new Set(sequence).size !== 5) continue;

    return {
      gameKey: "next_number",
      difficulty: "Standard",
      target: sequence[4],
      numbers: sequence.slice(0, 4),
      initialGrid: [],
    };
  }

  // RNG'nin olağan dışı biçimde geçerli dizi üretememesi durumunda da izin verilen sabit kurala uyan fallback.
  // 3 -> 8 -> 18 -> 38 -> 78 : her adım 2x+2.
  return {
    gameKey: "next_number",
    difficulty: "Standard",
    target: 78,
    numbers: [3, 8, 18, 38],
    initialGrid: [],
  };
}

function generateTwoPlayerNextNumberPuzzle() {
  const ruleTypes = ["multiply_plus", "multiply_minus", "plus_then_multiply", "minus_then_multiply"];
  const maxValue = 200;

  for (let attempt = 0; attempt < 12000; attempt += 1) {
    const multiplier = secureRandomInt(2, 13);
    const ruleType = ruleTypes[secureRandomInt(0, ruleTypes.length)];
    // Normal İkili Oyun'da (sayı ± y) × x ailesinde y kesinlikle 1'dir.
    const offsets = (ruleType === "plus_then_multiply" || ruleType === "minus_then_multiply")
      ? [1, 1, 1, 1]
      : generateNextNumberOffsetSeries(ruleType);
    const first = secureRandomInt(1, 21);
    const sequence = [first];

    for (let index = 0; index < 4; index += 1) {
      const next = nextNumberStep(sequence[sequence.length - 1], multiplier, offsets[index], ruleType);
      if (!Number.isInteger(next) || next <= 0 || next > maxValue) break;
      sequence.push(next);
    }
    if (sequence.length !== 5 || new Set(sequence).size !== 5) continue;
    return {
      gameKey: "next_number", difficulty: "Standard", target: sequence[4],
      numbers: sequence.slice(0, 4), initialGrid: [], twoPlayerVariant: true,
    };
  }

  return {
    gameKey: "next_number", difficulty: "Standard", target: 78,
    numbers: [3, 8, 18, 38], initialGrid: [], twoPlayerVariant: true,
  };
}

function validateNextNumberChallengeAnswer(puzzle, answer = {}) {
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const target = Number(puzzle?.target);
  const submitted = Number(answer?.nextNumber);
  const maxValue = puzzle?.twoPlayerVariant === true ? 200 : NEXT_NUMBER_MAX_VALUE;
  if (![3, 4].includes(numbers.length) || numbers.some((value) => !Number.isInteger(value))) return false;
  if (!Number.isInteger(target) || target < NEXT_NUMBER_MIN_VALUE || target > maxValue) return false;
  if (numbers.some((value) => value <= 0 || value > maxValue) || target <= 0) return false;
  if (new Set([...numbers, target]).size !== numbers.length + 1) return false;
  return Number.isInteger(submitted) && submitted === target;
}



const CONSECUTIVE_GRID_SIZE = 5;
const CONSECUTIVE_CELL_COUNT = 25;
const CONSECUTIVE_FIXED_COUNT = 10;
const CONSECUTIVE_POOL_COUNT = 15;

function consecutiveLineInfo(values) {
  if (!Array.isArray(values) || values.length !== CONSECUTIVE_GRID_SIZE) return { valid: false, step: null };
  const line = values.map(Number);
  if (!line.every(Number.isInteger)) return { valid: false, step: null };
  if (line[0] < 1 || line[0] >= 11) return { valid: false, step: null };
  const step = line[1] - line[0];
  if (!Number.isInteger(step) || step < 1 || step > 10) return { valid: false, step: null };
  for (let index = 2; index < line.length; index += 1) {
    if (line[index] - line[index - 1] !== step) return { valid: false, step: null };
  }
  return { valid: true, step };
}

function consecutiveGridSolved(gridRaw) {
  if (!Array.isArray(gridRaw) || gridRaw.length !== CONSECUTIVE_CELL_COUNT) return false;
  const grid = gridRaw.map(Number);
  if (!grid.every((value) => Number.isInteger(value) && value > 0 && value <= 200)) return false;

  const rowInfos = [];
  const colInfos = [];
  for (let row = 0; row < CONSECUTIVE_GRID_SIZE; row += 1) {
    rowInfos.push(consecutiveLineInfo(grid.slice(row * CONSECUTIVE_GRID_SIZE, row * CONSECUTIVE_GRID_SIZE + CONSECUTIVE_GRID_SIZE)));
  }
  for (let col = 0; col < CONSECUTIVE_GRID_SIZE; col += 1) {
    colInfos.push(consecutiveLineInfo(Array.from({ length: CONSECUTIVE_GRID_SIZE }, (_, row) => grid[row * CONSECUTIVE_GRID_SIZE + col])));
  }
  if (!rowInfos.every((item) => item.valid) || !colInfos.every((item) => item.valid)) return false;

  // Her satırın kendi artış miktarı diğer satırlardan, her sütununki de diğer sütunlardan farklıdır.
  if (new Set(rowInfos.map((item) => item.step)).size !== CONSECUTIVE_GRID_SIZE) return false;
  if (new Set(colInfos.map((item) => item.step)).size !== CONSECUTIVE_GRID_SIZE) return false;
  return true;
}

function consecutiveChooseInitialIndices() {
  const first = shuffled([0, 1, 2, 3, 4]);
  let second = null;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const candidate = shuffled([0, 1, 2, 3, 4]);
    if (candidate.every((col, row) => col !== first[row])) {
      second = candidate;
      break;
    }
  }
  if (!second) second = first.map((col) => (col + 1) % CONSECUTIVE_GRID_SIZE);

  const selected = [];
  for (let row = 0; row < CONSECUTIVE_GRID_SIZE; row += 1) {
    selected.push(row * CONSECUTIVE_GRID_SIZE + first[row]);
    selected.push(row * CONSECUTIVE_GRID_SIZE + second[row]);
  }
  return selected;
}

function generateConsecutivePuzzle() {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    // a(r,c) = start + verticalBase*r + horizontalBase*c + delta*r*c
    // => satır adımı horizontalBase + delta*r, sütun adımı verticalBase + delta*c.
    // Böylece her satır/sütun kendi içinde tam aritmetik dizi olur.
    const delta = secureRandomInt(1, 3); // 1 veya 2
    const horizontalBase = secureRandomInt(1, 3); // 1 veya 2
    const verticalBase = secureRandomInt(1, 3);   // 1 veya 2
    const maxStartByHorizontal = 10 - 4 * horizontalBase;
    const maxStartByVertical = 10 - 4 * verticalBase;
    const maxStart = Math.min(maxStartByHorizontal, maxStartByVertical, 6);
    if (maxStart < 1) continue;
    if (horizontalBase + 4 * delta > 10 || verticalBase + 4 * delta > 10) continue;
    const start = secureRandomInt(1, maxStart + 1);

    const solution = Array.from({ length: CONSECUTIVE_CELL_COUNT }, (_, index) => {
      const row = Math.floor(index / CONSECUTIVE_GRID_SIZE);
      const col = index % CONSECUTIVE_GRID_SIZE;
      return start + verticalBase * row + horizontalBase * col + delta * row * col;
    });
    if (!consecutiveGridSolved(solution)) continue;

    const fixedIndices = new Set(consecutiveChooseInitialIndices());
    const initialGrid = solution.map((value, index) => fixedIndices.has(index) ? value : null);
    const numbers = shuffled(solution.filter((_, index) => !fixedIndices.has(index)));
    if (initialGrid.filter((value) => value !== null).length !== CONSECUTIVE_FIXED_COUNT) continue;
    if (numbers.length !== CONSECUTIVE_POOL_COUNT) continue;

    return {
      gameKey: "consecutive",
      difficulty: "Standard",
      target: CONSECUTIVE_GRID_SIZE,
      numbers: solution,
      initialGrid,
    };
  }

  const solution = Array.from({ length: CONSECUTIVE_CELL_COUNT }, (_, index) => {
    const row = Math.floor(index / CONSECUTIVE_GRID_SIZE);
    const col = index % CONSECUTIVE_GRID_SIZE;
    return 1 + 2 * row + col + row * col;
  });
  const fallbackIndices = new Set([0, 1, 6, 7, 12, 13, 18, 19, 20, 24]);
  return {
    gameKey: "consecutive",
    difficulty: "Standard",
    target: CONSECUTIVE_GRID_SIZE,
    numbers: solution,
    initialGrid: solution.map((value, index) => fallbackIndices.has(index) ? value : null),
  };
}

function isConsecutivePuzzleEncodingValid(puzzle) {
  const target = Number(puzzle?.target);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  if (target !== CONSECUTIVE_GRID_SIZE || numbers.length !== CONSECUTIVE_CELL_COUNT || initialGrid.length !== CONSECUTIVE_CELL_COUNT) return false;
  if (!numbers.every((value) => Number.isInteger(value) && value > 0 && value <= 200)) return false;
  if (!consecutiveGridSolved(numbers)) return false;

  let fixedCount = 0;
  const rowCounts = Array(CONSECUTIVE_GRID_SIZE).fill(0);
  const colCounts = Array(CONSECUTIVE_GRID_SIZE).fill(0);
  for (let index = 0; index < initialGrid.length; index += 1) {
    const raw = initialGrid[index];
    if (raw === null || raw === undefined) continue;
    const value = Number(raw);
    if (!Number.isInteger(value) || value <= 0 || value > 200) return false;
    if (value !== numbers[index]) return false;
    fixedCount += 1;
    rowCounts[Math.floor(index / CONSECUTIVE_GRID_SIZE)] += 1;
    colCounts[index % CONSECUTIVE_GRID_SIZE] += 1;
  }
  if (fixedCount !== CONSECUTIVE_FIXED_COUNT) return false;
  if (!rowCounts.every((count) => count >= 1 && count <= 3)) return false;
  if (!colCounts.every((count) => count >= 1 && count <= 3)) return false;
  return true;
}

function validateConsecutiveChallengeAnswer(puzzle, answer = {}) {
  if (!isConsecutivePuzzleEncodingValid(puzzle)) return false;
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  if (grid.length !== CONSECUTIVE_CELL_COUNT || !grid.every(Number.isInteger)) return false;

  const initialGrid = puzzle.initialGrid;
  for (let index = 0; index < CONSECUTIVE_CELL_COUNT; index += 1) {
    const fixed = initialGrid[index];
    if (fixed !== null && fixed !== undefined && grid[index] !== Number(fixed)) return false;
  }

  if (!grid.every((value, index) => value === Number(puzzle.numbers[index]))) return false;
  return consecutiveGridSolved(grid);
}


function infiniteConsecutiveConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  // 1-60: 5x5 ve sayı üretim kuralı ikili oyunun mevcut Ardışık üretimiyle aynıdır.
  if (stage <= 20) return { size: 5, fixedCount: 15, classicTwoPlayerRules: true, startMin: 1, startMax: 9, stepMin: 1, stepMax: 10 };
  if (stage <= 40) return { size: 5, fixedCount: 12, classicTwoPlayerRules: true, startMin: 1, startMax: 9, stepMin: 1, stepMax: 10 };
  if (stage <= 60) return { size: 5, fixedCount: 10, classicTwoPlayerRules: true, startMin: 1, startMax: 9, stepMin: 1, stepMax: 10 };
  // 61-120: yine 5x5, fakat başlangıç ve artış aralıkları büyür.
  if (stage <= 80) return { size: 5, fixedCount: 12, classicTwoPlayerRules: false, startMin: 10, startMax: 20, stepMin: 10, stepMax: 20 };
  if (stage <= 100) return { size: 5, fixedCount: 11, classicTwoPlayerRules: false, startMin: 10, startMax: 20, stepMin: 10, stepMax: 20 };
  if (stage <= 120) return { size: 5, fixedCount: 10, classicTwoPlayerRules: false, startMin: 10, startMax: 20, stepMin: 10, stepMax: 20 };
  // 121+: 6x6; kullanıcı ayrıca dolu taş sayısı belirtmediği için eski 6x6 düzenindeki 12 sabit taş korunur.
  return { size: 6, fixedCount: 12, classicTwoPlayerRules: false, startMin: 20, startMax: 40, stepMin: 20, stepMax: 40 };
}

function infiniteConsecutiveGridSolved(gridRaw, cfg) {
  const size = cfg.size;
  if (!Array.isArray(gridRaw) || gridRaw.length !== size * size) return false;
  const grid = gridRaw.map(Number);
  if (!grid.every((value) => Number.isInteger(value) && value > 0 && value <= 9999)) return false;
  const rowSteps = [];
  const colSteps = [];
  for (let row = 0; row < size; row += 1) {
    const first = grid[row * size];
    const step = grid[row * size + 1] - first;
    if (row === 0 && (first < cfg.startMin || first > cfg.startMax)) return false;
    if (step < cfg.stepMin || step > cfg.stepMax) return false;
    for (let col = 2; col < size; col += 1) if (grid[row * size + col] - grid[row * size + col - 1] !== step) return false;
    rowSteps.push(step);
  }
  for (let col = 0; col < size; col += 1) {
    const step = grid[size + col] - grid[col];
    if (step < cfg.stepMin || step > cfg.stepMax) return false;
    for (let row = 2; row < size; row += 1) if (grid[row * size + col] - grid[(row - 1) * size + col] !== step) return false;
    colSteps.push(step);
  }
  return new Set(rowSteps).size === size && new Set(colSteps).size === size;
}

function infiniteConsecutiveInitialIndices(size, fixedCount) {
  const safeCount = Math.max(0, Math.min(size * size, Math.floor(Number(fixedCount || 0))));
  const selected = new Set();
  const shifts = shuffled(Array.from({ length: size }, (_, i) => i));
  const fullLayers = Math.floor(safeCount / size);
  for (let layer = 0; layer < fullLayers; layer += 1) {
    const shift = shifts[layer % shifts.length];
    for (let row = 0; row < size; row += 1) {
      selected.add(row * size + ((row + shift) % size));
    }
  }
  const remainder = safeCount - selected.size;
  if (remainder > 0) {
    const shift = shifts[fullLayers % shifts.length];
    const rows = shuffled(Array.from({ length: size }, (_, i) => i)).slice(0, remainder);
    rows.forEach((row) => selected.add(row * size + ((row + shift) % size)));
  }
  return [...selected];
}

function generateInfiniteConsecutivePuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteConsecutiveConfig(stage);
  const size = cfg.size;

  // İlk 60 aşamada çözüm matrisi ikili oyunun mevcut üreticisiyle birebir aynı kurallardan gelir;
  // yalnız başlangıçta açık bırakılacak hücre sayısı aşamaya göre değişir.
  if (cfg.classicTwoPlayerRules) {
    for (let attempt = 0; attempt < 500; attempt += 1) {
      const classic = generateConsecutivePuzzle();
      const solution = classic.numbers.map(Number);
      if (!consecutiveGridSolved(solution)) continue;
      const fixed = new Set(infiniteConsecutiveInitialIndices(size, cfg.fixedCount));
      const initialGrid = solution.map((value, index) => fixed.has(index) ? value : null);
      if (initialGrid.filter((value) => value != null).length !== cfg.fixedCount) continue;
      return { gameKey: "consecutive", difficulty: "Standard", target: size, numbers: solution, initialGrid, infiniteStage: stage };
    }
    throw new Error("Sonsuz Ardışık klasik bulmacası üretilemedi.");
  }

  for (let attempt = 0; attempt < 3000; attempt += 1) {
    const maxDelta = Math.max(1, Math.floor((cfg.stepMax - cfg.stepMin) / Math.max(1, size - 1)));
    const delta = secureRandomInt(1, maxDelta + 1);
    const maxBase = cfg.stepMax - delta * (size - 1);
    if (maxBase < cfg.stepMin) continue;
    const horizontalBase = secureRandomInt(cfg.stepMin, maxBase + 1);
    const verticalBase = secureRandomInt(cfg.stepMin, maxBase + 1);
    const start = secureRandomInt(cfg.startMin, cfg.startMax + 1);
    const solution = Array.from({ length: size * size }, (_, index) => {
      const row = Math.floor(index / size), col = index % size;
      return start + verticalBase * row + horizontalBase * col + delta * row * col;
    });
    if (!infiniteConsecutiveGridSolved(solution, cfg)) continue;
    const fixed = new Set(infiniteConsecutiveInitialIndices(size, cfg.fixedCount));
    const initialGrid = solution.map((value, index) => fixed.has(index) ? value : null);
    return { gameKey: "consecutive", difficulty: "Standard", target: size, numbers: solution, initialGrid, infiniteStage: stage };
  }
  throw new Error("Sonsuz Ardışık bulmacası üretilemedi.");
}

function validateInfiniteConsecutiveAnswer(puzzle, answer = {}) {
  const cfg = infiniteConsecutiveConfig(puzzle?.infiniteStage);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const validSolution = cfg.classicTwoPlayerRules
    ? (cfg.size === 5 && consecutiveGridSolved(numbers))
    : infiniteConsecutiveGridSolved(numbers, cfg);
  if (Number(puzzle?.target) !== cfg.size || !validSolution) return false;
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  if (initialGrid.length !== cfg.size * cfg.size || initialGrid.filter((v) => v != null).length !== cfg.fixedCount) return false;
  for (let i = 0; i < initialGrid.length; i += 1) {
    if (initialGrid[i] != null && Number(initialGrid[i]) !== numbers[i]) return false;
  }
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  const validGrid = cfg.classicTwoPlayerRules
    ? (cfg.size === 5 && consecutiveGridSolved(grid))
    : infiniteConsecutiveGridSolved(grid, cfg);
  if (grid.length !== cfg.size * cfg.size || !validGrid) return false;
  for (let i = 0; i < grid.length; i += 1) {
    if (initialGrid[i] != null && Number(initialGrid[i]) !== grid[i]) return false;
    if (grid[i] !== numbers[i]) return false;
  }
  return true;
}

const EQUATION_HUNT_MAX_LINEAR_SOLUTION = 20;
const EQUATION_HUNT_MAX_QUADRATIC_SOLUTION = 10;

function equationHuntRandomSign() {
  return secureRandomInt(0, 2) === 0 ? -1 : 1;
}

function equationHuntRandomSignedNonZero(maxAbs) {
  return equationHuntRandomSign() * secureRandomInt(1, maxAbs + 1);
}

function equationHuntQuadraticParams(solution) {
  const direct = secureRandomInt(0, 2) === 0;
  if (direct) {
    for (let attempt = 0; attempt < 30; attempt += 1) {
      const coefficient = secureRandomInt(1, 4); // 1..3
      const constant = equationHuntRandomSignedNonZero(12);
      if (coefficient * solution * solution + constant > 0) {
        return [0, coefficient, constant];
      }
    }
  }

  // (v ± k)². +k her zaman tek pozitif kök verir.
  // -k yalnız seçilen çözüm >= 2k ise kullanılır; böylece ikinci kök pozitif olamaz.
  const canUseMinus = solution >= 2;
  if (canUseMinus && secureRandomInt(0, 2) === 0) {
    const maxK = Math.min(5, Math.floor(solution / 2));
    if (maxK >= 1) {
      const k = secureRandomInt(1, maxK + 1);
      return [1, -k, 0];
    }
  }
  const k = secureRandomInt(1, 6);
  return [1, k, 0];
}

function generateEquationHuntPuzzle(forcedFamily = null) {
  // Önce aileyi seçip o aile içinde geçerli parametre bulunana kadar tekrar dene.
  // Böylece üretimi daha kolay olan bir denklem tipi diğer tipleri istatistiksel olarak ezmez;
  // yedi aile uzun vadede yaklaşık eşit olasılıkla gelir.
  const family = Number.isInteger(forcedFamily) && forcedFamily >= 1 && forcedFamily <= 7
    ? forcedFamily
    : secureRandomInt(1, 8);
  const pairIndex = secureRandomInt(0, 3);
  const maxSolution = family === 7
    ? EQUATION_HUNT_MAX_QUADRATIC_SOLUTION
    : EQUATION_HUNT_MAX_LINEAR_SOLUTION;

  for (let attempt = 0; attempt < 8000; attempt += 1) {
    const firstSolution = secureRandomInt(1, maxSolution + 1);
    const secondSolution = secureRandomInt(1, maxSolution + 1);
    let params = null;

    if (family === 1) {
      // ax ± by = r
      // cx ± dy = s
      const a = secureRandomInt(1, 6);
      const b = secureRandomInt(1, 6);
      const c = secureRandomInt(1, 6);
      const d = secureRandomInt(1, 6);
      const signB = equationHuntRandomSign();
      const signD = equationHuntRandomSign();
      const signedB = signB * b;
      const signedD = signD * d;
      const determinant = a * signedD - c * signedB;
      const rhs1 = a * firstSolution + signedB * secondSolution;
      const rhs2 = c * firstSolution + signedD * secondSolution;
      if (determinant === 0 || rhs1 <= 0 || rhs2 <= 0) continue;
      params = [a, signB, b, c, signD, d];
    } else if (family === 2) {
      // ax ± b = r
      // cy ± d = s
      const a = secureRandomInt(1, 6);
      const c = secureRandomInt(1, 6);
      const signB = equationHuntRandomSign();
      const signD = equationHuntRandomSign();
      const b = secureRandomInt(1, 21);
      const d = secureRandomInt(1, 21);
      if (a * firstSolution + signB * b <= 0) continue;
      if (c * secondSolution + signD * d <= 0) continue;
      params = [a, signB, b, c, signD, d];
    } else if (family === 3) {
      // ax + b = cx + d
      // ey + f = gy + h
      const a = secureRandomInt(1, 6);
      const c = secureRandomInt(1, 6);
      const e = secureRandomInt(1, 6);
      const g = secureRandomInt(1, 6);
      if (a === c || e === g) continue;
      const b = equationHuntRandomSignedNonZero(12);
      const f = equationHuntRandomSignedNonZero(12);
      const d = (a - c) * firstSolution + b;
      const h = (e - g) * secondSolution + f;
      if (d === 0 || h === 0 || Math.abs(d) > 40 || Math.abs(h) > 40) continue;
      if (a * firstSolution + b <= 0 || c * firstSolution + d <= 0) continue;
      if (e * secondSolution + f <= 0 || g * secondSolution + h <= 0) continue;
      params = [a, b, c, d, e, f, g, h];
    } else if (family === 4) {
      // ax + p = by + q
      // cx + r = dy + s
      const a = secureRandomInt(1, 6);
      const b = secureRandomInt(1, 6);
      const c = secureRandomInt(1, 6);
      const d = secureRandomInt(1, 6);
      if (a * d - b * c === 0) continue;
      const p = equationHuntRandomSignedNonZero(12);
      const r = equationHuntRandomSignedNonZero(12);
      const q = a * firstSolution + p - b * secondSolution;
      const s = c * firstSolution + r - d * secondSolution;
      if (q === 0 || s === 0 || Math.abs(q) > 50 || Math.abs(s) > 50) continue;
      if (a * firstSolution + p <= 0 || c * firstSolution + r <= 0) continue;
      if (b * secondSolution + q <= 0 || d * secondSolution + s <= 0) continue;
      params = [a, p, b, q, c, r, d, s];
    } else if (family === 5) {
      // a(x ± p) = r
      // b(y ± q) = s
      const a = secureRandomInt(1, 6);
      const b = secureRandomInt(1, 6);
      const p = equationHuntRandomSignedNonZero(8);
      const q = equationHuntRandomSignedNonZero(8);
      if (firstSolution + p <= 0 || secondSolution + q <= 0) continue;
      params = [a, p, b, q];
    } else if (family === 6) {
      // a(x ± p) + b(x ± q) = r
      // c(y ± r) + d(y ± s) = t
      const a = secureRandomInt(1, 6);
      const b = secureRandomInt(1, 6);
      const c = secureRandomInt(1, 6);
      const d = secureRandomInt(1, 6);
      const p = equationHuntRandomSignedNonZero(6);
      const q = equationHuntRandomSignedNonZero(6);
      const r = equationHuntRandomSignedNonZero(6);
      const s = equationHuntRandomSignedNonZero(6);
      if (firstSolution + p <= 0 || firstSolution + q <= 0) continue;
      if (secondSolution + r <= 0 || secondSolution + s <= 0) continue;
      if (a * (firstSolution + p) + b * (firstSolution + q) <= 0) continue;
      if (c * (secondSolution + r) + d * (secondSolution + s) <= 0) continue;
      params = [a, p, b, q, c, r, d, s];
    } else if (family === 7) {
      params = [
        ...equationHuntQuadraticParams(firstSolution),
        ...equationHuntQuadraticParams(secondSolution),
      ];
    }

    if (!params) continue;

    const puzzle = {
      gameKey: "equation_hunt",
      difficulty: "Standard",
      target: firstSolution,
      // [aile, değişkenÇifti, ikinciÇözüm, ...denklemParametreleri]
      numbers: [family, pairIndex, secondSolution, ...params],
      initialGrid: [],
    };
    if (isEquationHuntPuzzleEncodingValid(puzzle)) return puzzle;
  }

  // Zorlanmış aile kullanılıyorsa fallback de aynı ailede kalır; böylece Sonsuz Mod
  // aşama kuralı nadir üretim başarısızlığında bile bozulmaz.
  if (family === 3) {
    // 5x - 3 = 2x + 15 => x=6; 4y + 1 = y + 13 => y=4.
    return {
      gameKey: "equation_hunt",
      difficulty: "Standard",
      target: 6,
      numbers: [3, 0, 4, 5, -3, 2, 15, 4, 1, 1, 13],
      initialGrid: [],
    };
  }
  if (family === 7) {
    // x² + 1 = 10 => x=3; y² + 2 = 18 => y=4.
    return {
      gameKey: "equation_hunt",
      difficulty: "Standard",
      target: 3,
      numbers: [7, 0, 4, 0, 1, 1, 0, 1, 2],
      initialGrid: [],
    };
  }

  // Varsayılan güvenli fallback: 2x + 5 = 11, 3y - 4 = 8 => x=3, y=4.
  return {
    gameKey: "equation_hunt",
    difficulty: "Standard",
    target: 3,
    numbers: [2, 0, 4, 2, 1, 5, 3, -1, 4],
    initialGrid: [],
  };
}


function generateInfiniteEquationSystemPuzzle(variableCount, independentOneSide = false, coefficientMax = 6) {
  const n = Math.max(2, Math.min(4, Math.floor(Number(variableCount || 2))));
  const maxCoefficient = Math.max(1, Math.min(10, Math.floor(Number(coefficientMax || 6))));
  for (let attempt = 0; attempt < 5000; attempt += 1) {
    const solutions = Array.from({ length: n }, () => secureRandomInt(1, EQUATION_HUNT_MAX_LINEAR_SOLUTION + 1));
    const equations = [];
    let leftProduct = 1;
    let rightProduct = 1;
    for (let i = 0; i < n; i += 1) {
      const leftVar = independentOneSide ? i : i;
      const rightVar = independentOneSide ? -1 : (i + 1) % n;
      const leftCoeff = secureRandomInt(1, maxCoefficient + 1);
      const rightCoeff = independentOneSide ? 0 : secureRandomInt(1, maxCoefficient + 1);
      const leftConst = equationHuntRandomSignedNonZero(12);
      const leftValue = leftCoeff * solutions[leftVar] + leftConst;
      if (leftValue <= 0) { equations.length = 0; break; }
      const rightConst = independentOneSide
        ? leftValue
        : leftValue - rightCoeff * solutions[rightVar];
      if (!Number.isInteger(rightConst) || Math.abs(rightConst) > 80) { equations.length = 0; break; }
      if (!independentOneSide && rightCoeff * solutions[rightVar] + rightConst <= 0) { equations.length = 0; break; }
      equations.push(leftVar, leftCoeff, leftConst, rightVar, rightCoeff, rightConst);
      leftProduct *= leftCoeff;
      if (!independentOneSide) rightProduct *= rightCoeff;
    }
    if (equations.length !== n * 6) continue;
    // Döngüsel sistemde katsayı matrisi tekil olmasın. Bağımsız tek-taraflı sistem zaten tekildir değildir.
    if (!independentOneSide && leftProduct === rightProduct) continue;
    return {
      gameKey: "equation_hunt",
      difficulty: "Standard",
      target: solutions[0],
      // Aile 8: [8, n, çözüm2..n, her denklem için leftVar,leftCoeff,leftConst,rightVar,rightCoeff,rightConst]
      numbers: [8, n, ...solutions.slice(1), ...equations],
      initialGrid: [],
    };
  }
  throw new Error("Sonsuz Denklem Avı çok bilinmeyenli sistem üretilemedi.");
}

function generateInfiniteEquationHuntPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  // 1-10: tek bilinmeyenli, bilinmeyen yalnız bir tarafta (ax ± b = c).
  // 11-20: tek bilinmeyenli, bilinmeyen eşitliğin iki tarafında (ax ± b = cx ± d).
  // 21-40: mevcut ikinci derece Denklem Avı ailesi.
  // 41-60: iki bağımsız, tek taraflı lineer denklem (x ve y ayrı ayrı).
  // 61-80: iki bilinmeyenli, iki taraflı 2x2 lineer sistem; katsayılar 1..6.
  // 81+: yine aynı 2x2 yapı; yalnız x ve y katsayıları 1..10'a genişler.
  let puzzle;
  if (stage <= 10) puzzle = generateEquationHuntPuzzle(2);
  else if (stage <= 20) puzzle = generateEquationHuntPuzzle(3);
  else if (stage <= 40) puzzle = generateEquationHuntPuzzle(7);
  else if (stage <= 60) puzzle = generateInfiniteEquationSystemPuzzle(2, true, 6);
  else if (stage <= 80) puzzle = generateInfiniteEquationSystemPuzzle(2, false, 6);
  else puzzle = generateInfiniteEquationSystemPuzzle(2, false, 10);
  return { ...puzzle, infiniteStage: stage };
}

function isEquationHuntPuzzleEncodingValid(puzzle) {
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const firstSolution = Number(puzzle?.target);
  if (numbers.length < 3 || !numbers.every(Number.isInteger) || !Number.isInteger(firstSolution)) return false;

  const family = numbers[0];
  const pairIndex = numbers[1];
  const secondSolution = numbers[2];
  if (family < 1 || family > 8) return false;
  if (family !== 8 && (pairIndex < 0 || pairIndex > 2)) return false;

  const maxSolution = family === 7
    ? EQUATION_HUNT_MAX_QUADRATIC_SOLUTION
    : EQUATION_HUNT_MAX_LINEAR_SOLUTION;
  if (firstSolution < 1 || firstSolution > maxSolution) return false;
  if (family !== 8 && (secondSolution < 1 || secondSolution > maxSolution)) return false;

  const coefficient = (value, max = 5) => Number.isInteger(value) && value >= 1 && value <= max;
  const sign = (value) => value === -1 || value === 1;
  const nonZeroRange = (value, maxAbs) =>
    Number.isInteger(value) && value !== 0 && Math.abs(value) <= maxAbs;

  if (family === 1) {
    if (numbers.length !== 9) return false;
    const [a, signB, b, c, signD, d] = numbers.slice(3);
    const signedB = signB * b;
    const signedD = signD * d;
    return coefficient(a) && sign(signB) && coefficient(b) &&
      coefficient(c) && sign(signD) && coefficient(d) &&
      a * signedD - c * signedB !== 0 &&
      a * firstSolution + signedB * secondSolution > 0 &&
      c * firstSolution + signedD * secondSolution > 0;
  }

  if (family === 2) {
    if (numbers.length !== 9) return false;
    const [a, signB, b, c, signD, d] = numbers.slice(3);
    return coefficient(a) && sign(signB) && b >= 1 && b <= 20 &&
      coefficient(c) && sign(signD) && d >= 1 && d <= 20 &&
      a * firstSolution + signB * b > 0 &&
      c * secondSolution + signD * d > 0;
  }

  if (family === 3) {
    if (numbers.length !== 11) return false;
    const [a, b, c, d, e, f, g, h] = numbers.slice(3);
    return coefficient(a) && coefficient(c) && a !== c &&
      coefficient(e) && coefficient(g) && e !== g &&
      nonZeroRange(b, 40) && nonZeroRange(d, 40) &&
      nonZeroRange(f, 40) && nonZeroRange(h, 40) &&
      a * firstSolution + b === c * firstSolution + d &&
      e * secondSolution + f === g * secondSolution + h;
  }

  if (family === 4) {
    if (numbers.length !== 11) return false;
    const [a, p, b, q, c, r, d, s] = numbers.slice(3);
    return coefficient(a) && coefficient(b) && coefficient(c) && coefficient(d) &&
      a * d - b * c !== 0 &&
      nonZeroRange(p, 50) && nonZeroRange(q, 50) &&
      nonZeroRange(r, 50) && nonZeroRange(s, 50) &&
      a * firstSolution + p === b * secondSolution + q &&
      c * firstSolution + r === d * secondSolution + s &&
      a * firstSolution + p > 0 &&
      c * firstSolution + r > 0;
  }

  if (family === 5) {
    if (numbers.length !== 7) return false;
    const [a, p, b, q] = numbers.slice(3);
    return coefficient(a) && coefficient(b) &&
      nonZeroRange(p, 8) && nonZeroRange(q, 8) &&
      firstSolution + p > 0 &&
      secondSolution + q > 0;
  }

  if (family === 6) {
    if (numbers.length !== 11) return false;
    const [a, p, b, q, c, r, d, s] = numbers.slice(3);
    return coefficient(a) && coefficient(b) && coefficient(c) && coefficient(d) &&
      nonZeroRange(p, 6) && nonZeroRange(q, 6) &&
      nonZeroRange(r, 6) && nonZeroRange(s, 6) &&
      firstSolution + p > 0 && firstSolution + q > 0 &&
      secondSolution + r > 0 && secondSolution + s > 0 &&
      a * (firstSolution + p) + b * (firstSolution + q) > 0 &&
      c * (secondSolution + r) + d * (secondSolution + s) > 0;
  }

  if (family === 7) {
    if (numbers.length !== 9) return false;

    const validQuadratic = (solution, kind, firstParam, secondParam) => {
      if (kind === 0) {
        return coefficient(firstParam, 3) &&
          nonZeroRange(secondParam, 12) &&
          firstParam * solution * solution + secondParam > 0;
      }
      if (kind === 1) {
        return nonZeroRange(firstParam, 5) &&
          secondParam === 0 &&
          solution + firstParam > 0 &&
          (firstParam > 0 || solution >= 2 * Math.abs(firstParam));
      }
      return false;
    };

    return validQuadratic(firstSolution, numbers[3], numbers[4], numbers[5]) &&
      validQuadratic(secondSolution, numbers[6], numbers[7], numbers[8]);
  }


  if (family === 8) {
    const variableCount = numbers[1];
    if (!Number.isInteger(variableCount) || variableCount < 2 || variableCount > 4) return false;
    const expectedLength = 7 * variableCount + 1;
    if (numbers.length !== expectedLength) return false;
    const solutions = [firstSolution, ...numbers.slice(2, 2 + variableCount - 1)];
    if (solutions.length !== variableCount || solutions.some((value) => !Number.isInteger(value) || value < 1 || value > EQUATION_HUNT_MAX_LINEAR_SOLUTION)) return false;
    const start = variableCount + 1;
    for (let equation = 0; equation < variableCount; equation += 1) {
      const offset = start + equation * 6;
      const leftVar = numbers[offset];
      const leftCoeff = numbers[offset + 1];
      const leftConst = numbers[offset + 2];
      const rightVar = numbers[offset + 3];
      const rightCoeff = numbers[offset + 4];
      const rightConst = numbers[offset + 5];
      if (!Number.isInteger(leftVar) || leftVar < 0 || leftVar >= variableCount) return false;
      if (!Number.isInteger(leftCoeff) || leftCoeff < 1 || leftCoeff > 10) return false;
      if (!Number.isInteger(leftConst) || Math.abs(leftConst) > 80) return false;
      if (rightVar === -1) {
        if (rightCoeff !== 0 || !Number.isInteger(rightConst) || rightConst <= 0) return false;
        if (leftCoeff * solutions[leftVar] + leftConst !== rightConst) return false;
      } else {
        if (!Number.isInteger(rightVar) || rightVar < 0 || rightVar >= variableCount || rightVar === leftVar) return false;
        if (!Number.isInteger(rightCoeff) || rightCoeff < 1 || rightCoeff > 10) return false;
        if (!Number.isInteger(rightConst) || Math.abs(rightConst) > 80) return false;
        if (leftCoeff * solutions[leftVar] + leftConst !== rightCoeff * solutions[rightVar] + rightConst) return false;
      }
    }
    return true;
  }

  return false;
}

function validateEquationHuntChallengeAnswer(puzzle, answer = {}) {
  if (!isEquationHuntPuzzleEncodingValid(puzzle)) return false;
  const family = Number(puzzle?.numbers?.[0]);
  if (family === 8) {
    const variableCount = Number(puzzle.numbers[1]);
    const expected = [Number(puzzle.target), ...puzzle.numbers.slice(2, 2 + variableCount - 1).map(Number)];
    const values = Array.isArray(answer?.values) ? answer.values.map(Number) : [];
    return values.length === variableCount && values.every((value, index) => Number.isInteger(value) && value === expected[index]);
  }

  const firstValue = Number(answer?.firstValue);
  if (!Number.isInteger(firstValue)) return false;

  // Sonsuz Mod 1-20. aşamalar tek bilinmeyenli/tek denklemlidir. İkinci gizli
  // parametre yalnız ortak puzzle codec uyumluluğu için taşınır ve cevapta aranmaz.
  const infiniteStage = Math.max(0, Math.floor(Number(puzzle?.infiniteStage || 0)));
  if (infiniteStage >= 1 && infiniteStage <= 20) {
    return firstValue === Number(puzzle.target);
  }

  const secondValue = Number(answer?.secondValue);
  if (!Number.isInteger(secondValue)) return false;
  return firstValue === Number(puzzle.target) &&
    secondValue === Number(puzzle.numbers[2]);
}

function generatePuzzleForGame(gameKey, difficultyValue) {
  return gameHandler(gameKey).createPuzzle(difficultyValue);
}

function generateTwoPlayerPuzzleForGame(gameKey, difficultyValue) {
  const baseGameKey = normalizeBaseGameKey(gameKey);
  if (baseGameKey === "equal_sum") return generateEqualSumPuzzle(40);
  if (baseGameKey === "ratio_proportion") return generateTwoPlayerRatioProportionPuzzle();
  if (baseGameKey === "next_number") return generateTwoPlayerNextNumberPuzzle();
  return generatePuzzleForGame(gameKey, difficultyValue);
}

function generateSecurePuzzle(difficultyValue) {
  const difficulty = secureDifficulty(difficultyValue);
  const count = secureRandomInt(3, 5); // 3 veya 4 sayı

  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const numbers = shuffled(Array.from({ length: 9 }, (_, index) => index + 2)).slice(0, count);
    const operatorCount = count - 1;
    const operators = [];

    // Her bulmacada en az bir ×/÷ ve en az bir +/− bulunur.
    operators.push(["×", "÷"][secureRandomInt(0, 2)]);
    operators.push(["+", "−"][secureRandomInt(0, 2)]);
    while (operators.length < operatorCount) {
      operators.push(["+", "−", "×", "÷"][secureRandomInt(0, 4)]);
    }

    const shuffledNumbers = shuffled(numbers);
    const shuffledOperators = shuffled(operators);
    const result = evaluateExpression(shuffledNumbers, shuffledOperators);
    if (result === null) continue;
    const rounded = Math.round(result);
    if (Math.abs(result - rounded) < 0.0001 && rounded >= 1 && rounded < 100) {
      return { difficulty, target: rounded, numbers: shuffledNumbers };
    }
  }

  return { difficulty, target: 20, numbers: shuffled([2, 4, 5]) };
}
function challengeRewards(mode, stage, gameKey) {
  const safeStage = Math.max(1, Math.min(Number(stage || 1), (gameKey === "animal_value" || gameKey === "operation_match" || gameKey === "sets" || fourGame(gameKey)) ? 2_000_000_000 : 1000));
  if (mode === "infinite") {
    // 729 ve Rakam Avı aşağıdaki oyun-özel dallarda ele alınır.
    // Diğer oyunlarda sonsuz puan artık ulaşılan en yüksek aşamadır; XP ise
    // yalnız kişisel rekor aşaması geçildiğinde sabit 20 verilir.
    return { generalDelta: 0, infiniteDelta: safeStage, xpDelta: 20 };
  }
  return { generalDelta: 0, infiniteDelta: 0, xpDelta: 0 };
}

const TOURNAMENT_STAGE_REWARDS = [50, 150, 350, 1000, 2500, 7000, 18000, 50000];
const TOURNAMENT_STAGE_XP_REWARDS = [50, 100, 150, 200, 250, 300, 350, 400];
const TOURNAMENT_ENTRY_TICKET_COST = 0;
const TOURNAMENT_TICKET_MAX = 9999;
const TOURNAMENT_REWARDED_TICKETS_PER_AD = 5;
const TOURNAMENT_REWARDED_DAILY_MAX = 15;
const HUNDRED_DAILY_BASE_RIGHTS = 2;
const HUNDRED_DAILY_REWARDED_RIGHTS_MAX = 2;

function currentUtcDayKey() {
  return new Date().toISOString().slice(0, 10);
}

function nextUtcDayStartMillis() {
  const now = new Date();
  return Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0, 0);
}

function tournamentStageReward(stageValue) {
  const stage = Math.max(1, Math.min(Number(stageValue || 1), TOURNAMENT_STAGE_REWARDS.length));
  return TOURNAMENT_STAGE_REWARDS[stage - 1];
}

function tournamentStageXpReward(stageValue) {
  const stage = Math.max(1, Math.min(Number(stageValue || 1), TOURNAMENT_STAGE_XP_REWARDS.length));
  return TOURNAMENT_STAGE_XP_REWARDS[stage - 1];
}

const GAME_RIGHT_MAX = 10;
const GAME_RIGHT_REFILL_MS = 10 * 60 * 1000;
const BOT_FALLBACK_MIN_WAIT_MS = 20 * 1000;
const USERNAME_CHANGE_COOLDOWN_MS = 30 * 24 * 60 * 60 * 1000;
const MULTI_ROUND_MIN_SCORE_EXCLUSIVE = 2_000;

function normalizeRoundCount(value) {
  return Math.max(1, Math.min(Math.floor(Number(value || 1)), 3));
}

function assertRoundCountEligibility(roundCountValue, generalScore, stakePoints = 0) {
  const roundCount = normalizeRoundCount(roundCountValue);
  const score = Math.max(0, Number(generalScore || 0));
  if (roundCount > 1 && score <= MULTI_ROUND_MIN_SCORE_EXCLUSIVE) {
    const error = new Error("2 veya 3 ellik masa açmak/oynamak için 2.000 puandan fazla puan gerekir.");
    error.statusCode = 409;
    error.publicCode = "MULTI_ROUND_SCORE_REQUIRED";
    throw error;
  }
  return roundCount;
}

async function normalizeGameRightsInTransaction(client, playerId, playerAlreadyEnsured = false) {
  if (!playerAlreadyEnsured) {
    await ensureAuthenticatedPlayer(client, playerId);
  }
  const result = await client.query(
    `SELECT game_rights, game_rights_refill_at
     FROM player_progress WHERE player_id = $1 FOR UPDATE`,
    [playerId]
  );
  const row = result.rows[0] || {};
  const now = Date.now();
  const stored = Math.max(0, Math.min(Number(row.game_rights ?? GAME_RIGHT_MAX), GAME_RIGHT_MAX));
  const anchor = new Date(row.game_rights_refill_at || now).getTime();
  const elapsed = Math.max(0, now - anchor);
  const refillCount = stored >= GAME_RIGHT_MAX ? 0 : Math.floor(elapsed / GAME_RIGHT_REFILL_MS);
  const remaining = Math.min(GAME_RIGHT_MAX, stored + refillCount);
  const nextAnchor = remaining >= GAME_RIGHT_MAX
    ? now
    : anchor + refillCount * GAME_RIGHT_REFILL_MS;

  // Tasarruf: hak gerçekten değişmediyse PostgreSQL'e UPDATE gönderme.
  if (remaining !== stored) {
    await client.query(
      `UPDATE player_progress SET game_rights = $2,
         game_rights_refill_at = TO_TIMESTAMP($3 / 1000.0), updated_at = NOW()
       WHERE player_id = $1`,
      [playerId, remaining, nextAnchor]
    );
  }

  return {
    remainingRights: remaining,
    maxRights: GAME_RIGHT_MAX,
    lastRefillTimeMillis: nextAnchor,
    millisUntilNextRight: remaining >= GAME_RIGHT_MAX
      ? 0
      : Math.max(0, GAME_RIGHT_REFILL_MS - (now - nextAnchor)),
  };
}

function minimumTwoPlayerStake(difficulty) {
  return secureDifficulty(difficulty) === "Hard" ? 15 : 10;
}

function assertTwoPlayerTableStakeLimit(stakePoints) {
  const stake = Math.max(0, Math.floor(Number(stakePoints || 0)));
  if (stake > TWO_PLAYER_MAX_TABLE_STAKE) {
    const error = new Error("Bir ikili masanın puan değeri en fazla 10.000.000 olabilir.");
    error.statusCode = 409;
    error.publicCode = "TABLE_STAKE_ABOVE_MAX";
    throw error;
  }
  return stake;
}

function quickStakeRange(availableScore, difficulty) {
  // Bahis/masa puanı protokolü hâlâ Int tabanlıdır; toplam oyuncu skoru 2 milyarı
  // geçse bile yalnız bahis üretimi kendi bağımsız güvenli aralığında kalır.
  // Oyuncunun kendi puanı trilyonlarca olabilir; Hemen Oyna yalnız masa puanı
  // üretirken 10.000.000 tavanını kullanır.
  const score = Math.min(safeScoreNumber(availableScore), TWO_PLAYER_MAX_TABLE_STAKE);
  const minimum = minimumTwoPlayerStake(difficulty);
  const minStake = Math.max(minimum, Math.floor(score / 10));
  const maxStake = Math.max(minStake, Math.floor(score / 2));
  return { minStake, maxStake };
}

function randomStakeEndingWith50Or100(minimumValue, maximumValue) {
  const minimum = Math.max(0, Math.floor(Number(minimumValue || 0)));
  const maximum = Math.max(minimum, Math.floor(Number(maximumValue || minimum)));
  const endings = [];

  const fiftyMinMultiplier = Math.ceil((minimum - 50) / 100);
  const fiftyMaxMultiplier = Math.floor((maximum - 50) / 100);
  if (fiftyMinMultiplier <= fiftyMaxMultiplier) {
    endings.push({ offset: 50, minMultiplier: fiftyMinMultiplier, maxMultiplier: fiftyMaxMultiplier });
  }

  const hundredMinMultiplier = Math.ceil(minimum / 100);
  const hundredMaxMultiplier = Math.floor(maximum / 100);
  if (hundredMinMultiplier <= hundredMaxMultiplier) {
    endings.push({ offset: 0, minMultiplier: hundredMinMultiplier, maxMultiplier: hundredMaxMultiplier });
  }

  if (endings.length === 0) return null;
  const selected = endings[secureRandomInt(0, endings.length)];
  const multiplier = secureRandomInt(selected.minMultiplier, selected.maxMultiplier + 1);
  return multiplier * 100 + selected.offset;
}

function randomStakeWithNaturalEnding(minimumValue, maximumValue) {
  const minimum = Math.max(0, Math.floor(Number(minimumValue || 0)));
  const maximum = Math.max(minimum, Math.floor(Number(maximumValue || minimum)));
  if (maximum <= minimum) return minimum;

  if (secureRandomInt(0, 100) < 40) {
    const friendlyStake = randomStakeEndingWith50Or100(minimum, maximum);
    if (friendlyStake != null) return friendlyStake;
  }

  return secureRandomInt(minimum, maximum + 1);
}

function minimumOpenTableStake(availableScore, difficulty) {
  const score = safeScoreNumber(availableScore);
  // Toplam oyun puanı 10 milyonu aşsa bile oyuncu Sonsuz Masa liginde kalır.
  // Lig seçimi için yalnız karşılaştırma değeri tavana sıkıştırılır; gerçek puan değişmez.
  const leagueScore = Math.min(score, TWO_PLAYER_MAX_TABLE_STAKE);
  const lowestEligibleGroup = TWO_PLAYER_ROOM_GROUPS.find((group) =>
    leagueScore >= group.minScore && (group.maxScore == null || leagueScore <= group.maxScore)
  );
  return Math.max(
    minimumTwoPlayerStake(difficulty),
    Number(lowestEligibleGroup?.minScore || minimumTwoPlayerStake(difficulty))
  );
}

function assertOpenTableStake(stakePoints, availableScore, difficulty) {
  const minimum = minimumOpenTableStake(availableScore, difficulty);
  const requested = Math.floor(Number(stakePoints || 0));
  if (!Number.isFinite(requested) || requested < minimum) {
    const error = new Error(`Masa puanı, girebildiğiniz en düşük salon için en az ${minimum} olmalıdır.`);
    error.statusCode = 409;
    error.publicCode = "INVALID_WAGER";
    throw error;
  }
  assertTwoPlayerTableStakeLimit(requested);
  if (requested > Number(availableScore || 0)) {
    const error = new Error("Masa puanı mevcut oyun puanınızı aşamaz.");
    error.statusCode = 409;
    error.publicCode = "INSUFFICIENT_SCORE";
    throw error;
  }
  return requested;
}

function normalizeRequestedStake(value, difficulty, availableScore, allowAutomatic = false) {
  const minimum = minimumTwoPlayerStake(difficulty);
  const score = safeScoreNumber(availableScore);
  const requested = Math.floor(Number(value || 0));
  if (allowAutomatic && requested <= 0) {
    const { minStake: lower, maxStake: upper } = quickStakeRange(score, difficulty);
    return randomStakeWithNaturalEnding(lower, upper);
  }
  if (!Number.isFinite(requested) || requested < minimum) {
    const error = new Error(`Bu zorluk için oyun puanı en az ${minimum} olmalıdır.`);
    error.statusCode = 409;
    error.publicCode = "INVALID_WAGER";
    throw error;
  }
  assertTwoPlayerTableStakeLimit(requested);
  if (requested > score) {
    const error = new Error("Seçilen oyun puanı mevcut oyun puanınızı aşamaz.");
    error.statusCode = 409;
    error.publicCode = "INSUFFICIENT_SCORE";
    throw error;
  }
  return requested;
}

async function assertTwoPlayerEntryScoreInTransaction(
  client, playerId, difficulty, wagerPoints = 0, allowAutomatic = false, gameKey = "target_number"
) {
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const result = await client.query(
    `SELECT general_score FROM player_game_progress
     WHERE player_id = $1 AND game_key = $2 FOR UPDATE`,
    [playerId, baseGameKey]
  );
  const generalScore = Number(result.rows[0]?.general_score || 0);
  const requiredScore = minimumTwoPlayerStake(difficulty);
  if (generalScore < requiredScore) {
    const error = new Error(`Bu zorluk için en az ${requiredScore} oyun puanı gerekli.`);
    error.statusCode = 409;
    error.publicCode = 'INSUFFICIENT_SCORE';
    throw error;
  }
  const stakePoints = normalizeRequestedStake(wagerPoints, difficulty, generalScore, allowAutomatic);
  return { generalScore, stakePoints };
}

function normalizedGameRightConsumption(row, difficulty, wagerPoints, allowAutomatic = false) {
  const generalScore = Math.max(0, Number(row?.general_score || 0));
  const requiredScore = minimumTwoPlayerStake(difficulty);
  if (generalScore < requiredScore) {
    const error = new Error(`Bu zorluk için en az ${requiredScore} oyun puanı gerekli.`);
    error.statusCode = 409;
    error.publicCode = 'INSUFFICIENT_SCORE';
    throw error;
  }

  const stakePoints = normalizeRequestedStake(wagerPoints, difficulty, generalScore, allowAutomatic);
  const now = Date.now();
  const stored = Math.max(0, Math.min(Number(row?.game_rights ?? GAME_RIGHT_MAX), GAME_RIGHT_MAX));
  const anchor = new Date(row?.game_rights_refill_at || now).getTime();
  const elapsed = Math.max(0, now - anchor);
  const refillCount = stored >= GAME_RIGHT_MAX ? 0 : Math.floor(elapsed / GAME_RIGHT_REFILL_MS);
  const normalizedRemaining = Math.min(GAME_RIGHT_MAX, stored + refillCount);
  const normalizedAnchor = normalizedRemaining >= GAME_RIGHT_MAX
    ? now
    : anchor + refillCount * GAME_RIGHT_REFILL_MS;

  if (normalizedRemaining <= 0) {
    const error = new Error('İki oyunculu oyun hakkın kalmadı.');
    error.statusCode = 409;
    error.publicCode = 'NO_GAME_RIGHT';
    throw error;
  }

  const wasFull = normalizedRemaining >= GAME_RIGHT_MAX;
  const remaining = normalizedRemaining - 1;
  const consumedAnchor = wasFull ? now : normalizedAnchor;
  return {
    generalScore,
    stakePoints,
    remainingRights: remaining,
    maxRights: GAME_RIGHT_MAX,
    lastRefillTimeMillis: consumedAnchor,
    millisUntilNextRight: GAME_RIGHT_REFILL_MS,
  };
}

async function consumeGameRightInTransaction(client, playerId, difficulty, wagerPoints = minimumTwoPlayerStake(difficulty), allowAutomatic = false, gameKey = "target_number") {
  // Normal skor, bot hız profili ve turnuva ilerlemesi oyuna özeldir; yalnız 10 oyun hakkı ortaktır.
  const normalizedGameKey = normalizeBaseGameKey(gameKey);
  await ensurePlayerGameProgress(client, playerId, normalizedGameKey);
  const result = await client.query(
    `SELECT gp.general_score AS general_score, p.game_rights, p.game_rights_refill_at,
            gp.two_player_finish_count, gp.two_player_finish_total_ms,
            gp.two_player_score_count, gp.two_player_score_total, gp.bot_timing_game_count,
            gp.tournament_stage, gp.tournament_rights, gp.tournament_bank,
            gp.tournament_completed, p.tournament_tickets, gp.tournament_entry_active
     FROM player_game_progress gp
     JOIN player_progress p ON p.player_id = gp.player_id
     WHERE gp.player_id = $1 AND gp.game_key = $2
     FOR UPDATE OF p, gp`,
    [playerId, normalizedGameKey]
  );
  const lockedRow = result.rows[0] || {};
  const state = normalizedGameRightConsumption(
    lockedRow, difficulty, wagerPoints, allowAutomatic
  );
  state.finishProfile = normalizeTwoPlayerFinishProfile({
    finishCount: lockedRow.two_player_finish_count,
    finishTotalMs: lockedRow.two_player_finish_total_ms,
    scoreCount: lockedRow.two_player_score_count,
    scoreTotal: lockedRow.two_player_score_total,
    botGameCount: lockedRow.bot_timing_game_count,
    generalScore: lockedRow.general_score,
  });
  state.tournamentResponse = {
    currentStage: Math.max(1, Math.min(Number(lockedRow.tournament_stage || 1), 8)),
    remainingRights: Math.max(0, Math.min(Number(lockedRow.tournament_rights ?? 3), 3)),
    totalScore: Math.max(0, Number(lockedRow.tournament_bank || 0)),
    completed: lockedRow.tournament_completed === true,
    tickets: Math.max(0, Number(lockedRow.tournament_tickets || 0)),
    ticketCost: TOURNAMENT_ENTRY_TICKET_COST,
    entryActive: lockedRow.tournament_entry_active === true,
  };
  await client.query(
    `UPDATE player_progress SET game_rights = $2,
       game_rights_refill_at = TO_TIMESTAMP($3 / 1000.0), updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, state.remainingRights, state.lastRefillTimeMillis]
  );
  return state;
}

async function consumeGameRightsForPlayers(
  playerIds,
  difficulty,
  wagerPoints = minimumTwoPlayerStake(difficulty),
  gameKey = "target_number",
  enforcePublicScoreLimit = false
) {
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const uniqueIds = [...new Set((playerIds || []).filter(Boolean).map(String))].sort();
  if (uniqueIds.length === 0) return true;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // İki gerçek oyuncuyu tek seferde ve deterministik player_id sırasıyla kilitle.
    // Böylece oyuncu başına 3 sorgu yerine tüm eşleşme için 1 SELECT + 1 UPDATE yeterlidir.
    for (const playerId of uniqueIds) {
      await ensurePlayerGameProgress(client, playerId, baseGameKey);
    }
    const locked = await client.query(
      `SELECT gp.player_id, gp.general_score, p.game_rights, p.game_rights_refill_at
       FROM player_game_progress gp
       JOIN player_progress p ON p.player_id = gp.player_id
       WHERE gp.player_id = ANY($1::text[]) AND gp.game_key = $2
       ORDER BY gp.player_id
       FOR UPDATE OF gp, p`,
      [uniqueIds, baseGameKey]
    );
    if (locked.rowCount !== uniqueIds.length) {
      const error = new Error('Oyuncu hak durumu bulunamadı.');
      error.statusCode = 409;
      error.publicCode = 'PLAYER_STATE_MISSING';
      throw error;
    }

    const byId = new Map(locked.rows.map((row) => [String(row.player_id), row]));
    const states = uniqueIds.map((playerId) => {
      const row = byId.get(playerId);
      return {
        playerId,
        ...normalizedGameRightConsumption(row, difficulty, wagerPoints, false),
      };
    });

    await client.query(
      `UPDATE player_progress AS p
       SET game_rights = v.remaining_rights,
           game_rights_refill_at = TO_TIMESTAMP(v.anchor_ms / 1000.0),
           updated_at = NOW()
       FROM UNNEST($1::text[], $2::integer[], $3::bigint[])
         AS v(player_id, remaining_rights, anchor_ms)
       WHERE p.player_id = v.player_id`,
      [
        states.map((item) => item.playerId),
        states.map((item) => item.remainingRights),
        states.map((item) => item.lastRefillTimeMillis),
      ]
    );

    await client.query('COMMIT');
    return true;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

async function refundGameRightInTransaction(client, playerId) {
  const state = await normalizeGameRightsInTransaction(client, playerId, true);
  const refunded = Math.min(GAME_RIGHT_MAX, state.remainingRights + 1);
  const anchor = refunded >= GAME_RIGHT_MAX
    ? Date.now()
    : state.lastRefillTimeMillis;
  await client.query(
    `UPDATE player_progress SET game_rights = $2,
       game_rights_refill_at = TO_TIMESTAMP($3 / 1000.0), updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, refunded, anchor]
  );
}

async function refundConsumedGameRights(playerIds, gameKey = "target_number") {
  if (!pool) return new Map();
  const uniqueIds = [...new Set((playerIds || []).filter(Boolean).map(String))].sort();
  if (uniqueIds.length === 0) return new Map();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Nadir refund yolunda da oyuncu başına SELECT+UPDATE döngüsü kurma: bütün progress satırlarını
    // tek kilitli okumada normalize et, ardından tek batch UPDATE ile hakkı iade et.
    const locked = await client.query(
      `SELECT player_id, game_rights, game_rights_refill_at
       FROM player_progress
       WHERE player_id = ANY($1::text[])
       ORDER BY player_id
       FOR UPDATE`,
      [uniqueIds]
    );
    const now = Date.now();
    const byId = new Map(locked.rows.map((row) => [String(row.player_id), row]));
    const refunds = uniqueIds.map((playerId) => {
      const row = byId.get(playerId);
      if (!row) {
        const error = new Error('Oyuncu hak durumu bulunamadı.');
        error.statusCode = 409;
        error.publicCode = 'PLAYER_STATE_MISSING';
        throw error;
      }
      const stored = Math.max(0, Math.min(Number(row.game_rights ?? GAME_RIGHT_MAX), GAME_RIGHT_MAX));
      const anchor = new Date(row.game_rights_refill_at || now).getTime();
      const elapsed = Math.max(0, now - anchor);
      const refillCount = stored >= GAME_RIGHT_MAX ? 0 : Math.floor(elapsed / GAME_RIGHT_REFILL_MS);
      const normalizedRemaining = Math.min(GAME_RIGHT_MAX, stored + refillCount);
      const normalizedAnchor = normalizedRemaining >= GAME_RIGHT_MAX
        ? now
        : anchor + refillCount * GAME_RIGHT_REFILL_MS;
      const refunded = Math.min(GAME_RIGHT_MAX, normalizedRemaining + 1);
      return {
        playerId,
        remainingRights: refunded,
        anchorMillis: refunded >= GAME_RIGHT_MAX ? now : normalizedAnchor,
      };
    });

    await client.query(
      `UPDATE player_progress AS p
       SET game_rights = v.remaining_rights,
           game_rights_refill_at = TO_TIMESTAMP(v.anchor_ms / 1000.0),
           updated_at = NOW()
       FROM UNNEST($1::text[], $2::integer[], $3::bigint[])
         AS v(player_id, remaining_rights, anchor_ms)
       WHERE p.player_id = v.player_id`,
      [
        refunds.map((item) => item.playerId),
        refunds.map((item) => item.remainingRights),
        refunds.map((item) => item.anchorMillis),
      ]
    );

    const states = new Map();
    for (const playerId of uniqueIds) {
      states.set(playerId, {
        ...(await readAuthoritativePlayerState(client, playerId, normalizeBaseGameKey(gameKey))),
        generalDelta: 0,
        infiniteDelta: 0,
        xpDelta: 0,
      });
    }
    await client.query('COMMIT');
    return states;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

// Bot fallback bekleme bilgisi geçicidir; PostgreSQL yerine RAM'de tutulur.
// Render restartında kaybolması güvenlik sorunu değildir: oyuncu gerçek rakibi yeniden kısa süre arar.
const botFallbackEligibility = new Map();
const BOT_FALLBACK_RAM_MAX_AGE_MS = Math.max(BOT_FALLBACK_MIN_WAIT_MS * 4, 5 * 60_000);

async function markBotFallbackEligibility(playerId, gameKey, difficulty) {
  if (!playerId) return;
  const rawGameKey = String(gameKey || "target_number").trim().toLowerCase();
  const normalizedGameKey = rawGameKey.includes("_tournament")
    ? gameModeKey(rawGameKey, "tournament")
    : normalizeBaseGameKey(rawGameKey);
  const normalizedDifficulty = secureDifficulty(difficulty);
  const existing = botFallbackEligibility.get(String(playerId));
  if (
    existing &&
    existing.gameKey === normalizedGameKey &&
    existing.difficulty === normalizedDifficulty
  ) {
    return;
  }
  const now = Date.now();
  botFallbackEligibility.set(String(playerId), {
    gameKey: normalizedGameKey,
    difficulty: normalizedDifficulty,
    eligibleAt: now + BOT_FALLBACK_MIN_WAIT_MS,
    createdAt: now,
  });
}

async function clearBotFallbackEligibilityForPlayers(playerIds) {
  for (const playerId of new Set((playerIds || []).filter(Boolean).map(String))) {
    botFallbackEligibility.delete(playerId);
  }
}

async function consumeBotFallbackEligibilityInTransaction(
  _client,
  playerId,
  expectedGameKey,
  expectedDifficulty
) {
  const rawGameKey = String(expectedGameKey || "target_number").trim().toLowerCase();
  const normalizedGameKey = rawGameKey.includes("_tournament")
    ? gameModeKey(rawGameKey, "tournament")
    : normalizeBaseGameKey(rawGameKey);
  const normalizedDifficulty = secureDifficulty(expectedDifficulty);
  const key = String(playerId || "");
  const entry = botFallbackEligibility.get(key);
  if (
    !entry ||
    entry.gameKey !== normalizedGameKey ||
    entry.difficulty !== normalizedDifficulty ||
    Date.now() < Number(entry.eligibleAt || 0)
  ) {
    const error = new Error("Bot eşleşmesi için önce gerçek oyuncu aranmalıdır.");
    error.statusCode = 409;
    error.publicCode = "BOT_FALLBACK_NOT_READY";
    throw error;
  }
  botFallbackEligibility.delete(key);
}

function cleanupBotFallbackEligibility(now = Date.now()) {
  for (const [playerId, entry] of botFallbackEligibility) {
    if (now - Number(entry.createdAt || 0) > BOT_FALLBACK_RAM_MAX_AGE_MS) {
      botFallbackEligibility.delete(playerId);
    }
  }
}


function playerLevelForTotalXp(totalXpValue) {
  const totalXp = Math.max(0, Math.min(Number(totalXpValue || 0), 2_000_000_000));
  const calculated = Math.floor((1 + Math.sqrt(1 + 4 * totalXp)) / 2);
  return Math.max(1, Math.min(calculated, 1000));
}

function levelMilestoneReward(levelValue) {
  const level = Number(levelValue || 0);
  if (level < 10 || level > 1000 || level % 10 !== 0) return null;
  // Seviye ödülleri artık oyun puanı üretmez. Her 10 seviyede doğrudan
  // level/10 elmas verilir: 30 -> 3, 70 -> 7, 130 -> 13 ...
  return { level, generalScore: 0, diamonds: Math.floor(level / 10) };
}

function calculateLevelMilestoneSettlement(totalXpValue, claimedThroughValue) {
  const currentLevel = playerLevelForTotalXp(totalXpValue);
  const eligibleThroughLevel = Math.min(1000, Math.floor(currentLevel / 10) * 10);
  const claimedThroughLevel = Math.max(
    0,
    Math.min(1000, Math.floor(Number(claimedThroughValue || 0) / 10) * 10)
  );
  if (eligibleThroughLevel <= claimedThroughLevel) {
    return { claimedThroughLevel, generalDelta: 0, diamondDelta: 0 };
  }
  let generalDelta = 0;
  let diamondDelta = 0;
  for (let level = claimedThroughLevel + 10; level <= eligibleThroughLevel; level += 10) {
    const reward = levelMilestoneReward(level);
    if (!reward) continue;
    generalDelta += reward.generalScore;
    diamondDelta += reward.diamonds;
  }
  return {
    claimedThroughLevel: eligibleThroughLevel,
    generalDelta,
    diamondDelta,
  };
}

async function settleLevelMilestoneRewardsInTransaction(client, playerId) {
  const progressResult = await client.query(
    `SELECT total_xp, level_reward_claimed_through
     FROM player_progress
     WHERE player_id = $1
     FOR UPDATE`,
    [playerId]
  );
  const row = progressResult.rows[0];
  if (!row) return { claimedThroughLevel: 0, generalDelta: 0, diamondDelta: 0 };

  const currentLevel = playerLevelForTotalXp(row.total_xp);
  const eligibleThroughLevel = Math.min(1000, Math.floor(currentLevel / 10) * 10);
  const claimedThroughLevel = Math.max(
    0,
    Math.min(1000, Math.floor(Number(row.level_reward_claimed_through || 0) / 10) * 10)
  );

  if (eligibleThroughLevel <= claimedThroughLevel) {
    return { claimedThroughLevel, generalDelta: 0, diamondDelta: 0 };
  }

  let generalDelta = 0;
  let diamondDelta = 0;
  for (let level = claimedThroughLevel + 10; level <= eligibleThroughLevel; level += 10) {
    const reward = levelMilestoneReward(level);
    if (!reward) continue;
    generalDelta += reward.generalScore;
    diamondDelta += reward.diamonds;
  }

  if (generalDelta > 0) {
    await applyLeaderboardScoreDeltaInTransaction(client, playerId, generalDelta, 0);
  }

  await client.query(
    `UPDATE player_progress
     SET diamond_balance = LEAST(diamond_balance + $2, 2000000000),
         level_reward_claimed_through = $3,
         updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, diamondDelta, eligibleThroughLevel]
  );

  return {
    claimedThroughLevel: eligibleThroughLevel,
    generalDelta,
    diamondDelta,
  };
}

const INITIAL_PER_GAME_SCORE = 20;

async function ensurePlayerGameProgress(client, playerId, gameKey) {
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const monthKey = currentMonthKey();
  await client.query(
    `INSERT INTO player_game_progress (
       player_id, game_key, general_score, monthly_key, monthly_general_score
     )
     VALUES ($1, $2, $3, $4, $3)
     ON CONFLICT (player_id, game_key) DO NOTHING`,
    [playerId, baseGameKey, INITIAL_PER_GAME_SCORE, monthKey]
  );
  return baseGameKey;
}

async function markGamePlayedInTransaction(client, playerId, gameKey) {
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  await client.query(
    `UPDATE player_game_progress
     SET has_played = TRUE, updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2 AND has_played = FALSE`,
    [playerId, baseGameKey]
  );
  return baseGameKey;
}

async function readAllGameGeneralScores(client, playerId) {
  const gameKeys = Object.keys(GAME_DEFINITIONS);
  const scores = Object.fromEntries(
    gameKeys.map((gameKey) => [gameKey, safeScoreNumber(INITIAL_PER_GAME_SCORE)])
  );
  const result = await client.query(
    `SELECT game_key, general_score
     FROM player_game_progress
     WHERE player_id = $1 AND game_key = ANY($2::text[])`,
    [playerId, gameKeys]
  );
  for (const row of result.rows) {
    const gameKey = normalizeBaseGameKey(row.game_key);
    if (Object.prototype.hasOwnProperty.call(scores, gameKey)) {
      scores[gameKey] = safeScoreNumber(row.general_score, INITIAL_PER_GAME_SCORE);
    }
  }
  return scores;
}

async function readPlayerGameProgress(client, playerId, gameKey, forUpdate = false) {
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const result = await client.query(
    `SELECT * FROM player_game_progress
     WHERE player_id = $1 AND game_key = $2${forUpdate ? " FOR UPDATE" : ""}`,
    [playerId, baseGameKey]
  );
  return { gameKey: baseGameKey, row: result.rows[0] || {} };
}

async function normalizeHundredDailyAccessInTransaction(client, playerId, gameKey = "target_number", playerAlreadyEnsured = false) {
  if (!playerAlreadyEnsured) await ensureAuthenticatedPlayer(client, playerId);
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const result = await client.query(
    `SELECT p.hundred_daily_key, p.hundred_daily_base_used_count,
            p.hundred_daily_ad_used, p.hundred_rewarded_rights,
            gp.hundred_active, gp.hundred_stage
     FROM player_progress p
     JOIN player_game_progress gp ON gp.player_id = p.player_id AND gp.game_key = $2
     WHERE p.player_id = $1
     FOR UPDATE OF p, gp`,
    [playerId, baseGameKey]
  );
  const row = result.rows[0] || {};
  const todayKey = currentUtcDayKey();
  let dailyKey = String(row.hundred_daily_key || "");
  let baseUsedCount = Math.max(0, Math.min(
    Number(row.hundred_daily_base_used_count || 0),
    HUNDRED_DAILY_BASE_RIGHTS
  ));
  let adUsed = row.hundred_daily_ad_used === true;
  let rewardedRights = Math.max(0, Math.min(Number(row.hundred_rewarded_rights || 0), HUNDRED_DAILY_REWARDED_RIGHTS_MAX));

  if (dailyKey !== todayKey) {
    dailyKey = todayKey;
    baseUsedCount = 0;
    adUsed = false;
    rewardedRights = 0;
    await client.query(
      `UPDATE player_progress SET
         hundred_daily_key = $2,
         hundred_daily_base_used_count = 0,
         hundred_daily_ad_used = FALSE,
         hundred_rewarded_rights = 0,
         updated_at = NOW()
       WHERE player_id = $1`,
      [playerId, todayKey]
    );
  }

  const baseRightsRemaining = Math.max(0, HUNDRED_DAILY_BASE_RIGHTS - baseUsedCount);
  const active = row.hundred_active === true;
  return {
    gameKey: baseGameKey,
    active,
    stage: Math.max(0, Math.min(Number(row.hundred_stage || 0), 12)),
    dayKey: dailyKey,
    baseUsedCount,
    baseRightsRemaining,
    rewardedRightsRemaining: rewardedRights,
    rewardedAdUsedToday: adUsed,
    rewardedAdAvailable: !active && baseRightsRemaining <= 0 && !adUsed && rewardedRights <= 0,
    canStart: !active && (baseRightsRemaining + rewardedRights > 0),
    nextResetAtMillis: nextUtcDayStartMillis(),
  };
}

async function grantHundredRewardedRightInTransaction(client, playerId, gameKey = "target_number") {
  const access = await normalizeHundredDailyAccessInTransaction(client, playerId, gameKey, false);
  if (access.active) {
    const error = new Error("Aktif 100 kişilik oyun varken reklam hakkı alınamaz.");
    error.statusCode = 409; error.publicCode = "HUNDRED_RUN_ACTIVE"; throw error;
  }
  if (access.baseRightsRemaining > 0) {
    const error = new Error("Önce bugünkü 2 ücretsiz 100 kişilik oyun hakkını kullanmalısınız.");
    error.statusCode = 409; error.publicCode = "HUNDRED_FREE_RIGHT_AVAILABLE"; throw error;
  }
  if (access.rewardedAdUsedToday) {
    if (access.rewardedRightsRemaining > 0) return readAuthoritativePlayerState(client, playerId, access.gameKey);
    const error = new Error("Bugün reklam izleyerek alınabilecek 2 ek 100 kişilik oyun hakkını kullandınız.");
    error.statusCode = 409; error.publicCode = "HUNDRED_AD_ALREADY_USED"; throw error;
  }
  await client.query(
    `UPDATE player_progress SET
       hundred_daily_ad_used = TRUE,
       hundred_rewarded_rights = $2,
       updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, HUNDRED_DAILY_REWARDED_RIGHTS_MAX]
  );
  return readAuthoritativePlayerState(client, playerId, access.gameKey);
}

async function grantTournamentTicketInTransaction(client, playerId, gameKey = "target_number") {
  await ensureAuthenticatedPlayer(client, playerId);
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const result = await client.query(
    `SELECT tournament_tickets, tournament_reward_day_key, tournament_rewarded_tickets_today
     FROM player_progress WHERE player_id = $1 FOR UPDATE`,
    [playerId]
  );
  const row = result.rows[0] || {};
  const todayKey = currentUtcDayKey();
  let rewardedToday = String(row.tournament_reward_day_key || "") === todayKey
    ? Math.max(0, Math.min(Number(row.tournament_rewarded_tickets_today || 0), TOURNAMENT_REWARDED_DAILY_MAX))
    : 0;
  if (rewardedToday >= TOURNAMENT_REWARDED_DAILY_MAX) {
    const error = new Error("Bugün reklam izleyerek kazanabileceğiniz 15 turnuva biletini aldınız.");
    error.statusCode = 409; error.publicCode = "TOURNAMENT_REWARDED_DAILY_LIMIT"; throw error;
  }
  const grant = Math.min(TOURNAMENT_REWARDED_TICKETS_PER_AD, TOURNAMENT_REWARDED_DAILY_MAX - rewardedToday);
  rewardedToday += grant;
  await client.query(
    `UPDATE player_progress SET
       tournament_tickets = LEAST(tournament_tickets + $2, $3),
       tournament_reward_day_key = $4,
       tournament_rewarded_tickets_today = $5,
       updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, grant, TOURNAMENT_TICKET_MAX, todayKey, rewardedToday]
  );
  const state = await readAuthoritativePlayerState(client, playerId, baseGameKey);
  return { ...state, rewardedTournamentTicketsGranted: grant, rewardedTournamentTicketsToday: rewardedToday,
    rewardedTournamentTicketsRemainingToday: Math.max(0, TOURNAMENT_REWARDED_DAILY_MAX - rewardedToday) };
}

async function enterTournamentInTransaction(client, playerId, gameKey = "target_number") {
  await ensureAuthenticatedPlayer(client, playerId);
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const result = await client.query(
    `SELECT p.tournament_tickets,
            gp.tournament_entry_active, gp.tournament_stage, gp.tournament_rights,
            gp.tournament_bank, gp.tournament_completed
     FROM player_progress p
     JOIN player_game_progress gp ON gp.player_id = p.player_id AND gp.game_key = $2
     WHERE p.player_id = $1
     FOR UPDATE OF p, gp`,
    [playerId, baseGameKey]
  );
  const row = result.rows[0] || {};
  if (row.tournament_entry_active === true) return readAuthoritativePlayerState(client, playerId, baseGameKey);
  const tickets = Math.max(0, Number(row.tournament_tickets || 0));
  if (tickets < TOURNAMENT_ENTRY_TICKET_COST) {
    const error = new Error(`Turnuvaya girmek için ${TOURNAMENT_ENTRY_TICKET_COST} bilet gerekli.`);
    error.statusCode = 409; error.publicCode = "TOURNAMENT_TICKETS_REQUIRED"; throw error;
  }
  await client.query(
    `WITH ticket_update AS (
       UPDATE player_progress
       SET tournament_tickets = tournament_tickets - $3, updated_at = NOW()
       WHERE player_id = $1
     )
     UPDATE player_game_progress SET
       tournament_entry_active = TRUE,
       tournament_stage = 1,
       tournament_rights = 3,
       tournament_bank = 0,
       tournament_completed = FALSE,
       updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2`,
    [playerId, baseGameKey, TOURNAMENT_ENTRY_TICKET_COST]
  );
  return readAuthoritativePlayerState(client, playerId, baseGameKey);
}

async function readAuthoritativePlayerState(client, playerId, gameKey = "target_number") {
  await ensureAuthenticatedPlayer(client, playerId);
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const result = await client.query(
    `SELECT p.total_xp, p.diamond_balance, p.level_reward_claimed_through,
            p.tournament_tickets, p.tournament_reward_day_key, p.tournament_rewarded_tickets_today,
            p.hundred_daily_key, p.hundred_daily_base_used_count,
            p.hundred_daily_ad_used, p.hundred_rewarded_rights,
            p.game_rights, p.game_rights_refill_at,
            gp.general_score AS game_general_score,
            gp.infinite_score AS game_infinite_score,
            gp.infinite_run_score, gp.infinite_next_stage,
            gp.tournament_stage, gp.tournament_rights, gp.tournament_bank,
            gp.tournament_completed, gp.tournament_entry_active,
            gp.hundred_active, gp.hundred_stage,
            pl.username, pl.country, pl.username_user_set,
            pl.username_change_count, pl.username_last_changed_at,
            pl.updated_at AS profile_updated_at
     FROM player_progress p
     JOIN player_game_progress gp ON gp.player_id = p.player_id AND gp.game_key = $2
     JOIN players pl ON pl.player_id = p.player_id
     WHERE p.player_id = $1
     FOR UPDATE OF p, gp`,
    [playerId, baseGameKey]
  );
  const row = result.rows[0] || {};
  const now = Date.now();

  const totalXp = Math.max(0, Math.min(Number(row.total_xp || 0), 2_000_000_000));
  const levelSettlement = calculateLevelMilestoneSettlement(totalXp, row.level_reward_claimed_through);
  const storedClaimedThrough = Math.max(0, Math.min(1000,
    Math.floor(Number(row.level_reward_claimed_through || 0) / 10) * 10));
  const levelSettlementNeeded = levelSettlement.claimedThroughLevel !== storedClaimedThrough;
  if (levelSettlement.generalDelta > 0) {
    await applyGameGeneralScoreDeltaInTransaction(
      client, playerId, baseGameKey, levelSettlement.generalDelta
    );
  }

  const todayKey = currentUtcDayKey();
  const hundredResetNeeded = String(row.hundred_daily_key || "") !== todayKey;
  const hundredBaseUsedCount = hundredResetNeeded ? 0 : Math.max(0, Math.min(
    Number(row.hundred_daily_base_used_count || 0),
    HUNDRED_DAILY_BASE_RIGHTS
  ));
  const hundredAdUsed = hundredResetNeeded ? false : row.hundred_daily_ad_used === true;
  const hundredRewardedRights = hundredResetNeeded ? 0 : Math.max(0,
    Math.min(Number(row.hundred_rewarded_rights || 0), HUNDRED_DAILY_REWARDED_RIGHTS_MAX));
  const hundredBaseRightsRemaining = Math.max(0, HUNDRED_DAILY_BASE_RIGHTS - hundredBaseUsedCount);
  const hundredActive = row.hundred_active === true;

  const storedGameRights = Math.max(0, Math.min(Number(row.game_rights ?? GAME_RIGHT_MAX), GAME_RIGHT_MAX));
  const storedGameRightsAnchor = new Date(row.game_rights_refill_at || now).getTime();
  const gameRightsElapsed = Math.max(0, now - storedGameRightsAnchor);
  const gameRightsRefillCount = storedGameRights >= GAME_RIGHT_MAX ? 0 : Math.floor(gameRightsElapsed / GAME_RIGHT_REFILL_MS);
  const gameRightsRemaining = Math.min(GAME_RIGHT_MAX, storedGameRights + gameRightsRefillCount);
  const gameRightsAnchor = gameRightsRemaining >= GAME_RIGHT_MAX
    ? now
    : storedGameRightsAnchor + gameRightsRefillCount * GAME_RIGHT_REFILL_MS;
  const gameRightsChanged = gameRightsRemaining !== storedGameRights;

  if (levelSettlementNeeded || hundredResetNeeded || gameRightsChanged) {
    await client.query(
      `UPDATE player_progress SET
         diamond_balance = LEAST(diamond_balance + $2, 2000000000),
         level_reward_claimed_through = $3,
         hundred_daily_key = $4,
         hundred_daily_base_used_count = $5,
         hundred_daily_ad_used = $6,
         hundred_rewarded_rights = $7,
         game_rights = $8,
         game_rights_refill_at = TO_TIMESTAMP($9 / 1000.0),
         updated_at = NOW()
       WHERE player_id = $1`,
      [
        playerId,
        levelSettlementNeeded ? levelSettlement.diamondDelta : 0,
        levelSettlementNeeded ? levelSettlement.claimedThroughLevel : storedClaimedThrough,
        todayKey,
        hundredBaseUsedCount,
        hundredAdUsed,
        hundredRewardedRights,
        gameRightsRemaining,
        gameRightsAnchor,
      ]
    );
  }

  const gameGeneralScore = safeScoreNumber(
    Number(row.game_general_score || 0) + (levelSettlementNeeded ? levelSettlement.generalDelta : 0)
  );
  const diamondBalance = Math.max(0, Math.min(2_000_000_000,
    Number(row.diamond_balance || 0) + (levelSettlementNeeded ? levelSettlement.diamondDelta : 0)));
  const rewardedTournamentToday = String(row.tournament_reward_day_key || "") === todayKey
    ? Math.max(0, Math.min(Number(row.tournament_rewarded_tickets_today || 0), TOURNAMENT_REWARDED_DAILY_MAX))
    : 0;

  return {
    gameKey: baseGameKey,
    // generalScore/infiniteScore artık aktif oyunun kendi skorlarıdır.
    generalScore: gameGeneralScore,
    infiniteScore: safeScoreNumber(row.game_infinite_score),
    gameInfiniteScore: safeScoreNumber(row.game_infinite_score),
    totalXp,
    diamondBalance,
    levelRewardClaimedThrough: levelSettlementNeeded ? levelSettlement.claimedThroughLevel : storedClaimedThrough,
    levelRewardSettlement: levelSettlementNeeded ? levelSettlement : {
      claimedThroughLevel: storedClaimedThrough, generalDelta: 0, diamondDelta: 0,
    },
    runScore: safeScoreNumber(row.infinite_run_score),
    infiniteNextStage: Math.max(1, Number(row.infinite_next_stage || 1)),
    profile: {
      username: safeUsername(row.username || ""),
      userSet: row.username_user_set === true,
      changeCountAfterInitial: Math.max(0, Number(row.username_change_count || 0)),
      lastChangeTimeMillis: timestampMillis(row.username_last_changed_at),
      updatedAtMillis: timestampMillis(row.profile_updated_at),
      country: safeCountry(row.country),
    },
    tournament: {
      currentStage: Math.max(1, Math.min(Number(row.tournament_stage || 1), 8)),
      remainingRights: Math.max(0, Math.min(Number(row.tournament_rights ?? 3), 3)),
      totalScore: Math.max(0, Number(row.tournament_bank || 0)),
      completed: row.tournament_completed === true,
      tickets: Math.max(0, Number(row.tournament_tickets || 0)),
      ticketCost: TOURNAMENT_ENTRY_TICKET_COST,
      entryActive: row.tournament_entry_active === true,
      rewardedTicketsToday: rewardedTournamentToday,
      rewardedTicketsRemainingToday: Math.max(0, TOURNAMENT_REWARDED_DAILY_MAX - rewardedTournamentToday),
    },
    hundred: {
      active: hundredActive,
      stage: Math.max(0, Math.min(Number(row.hundred_stage || 0), 12)),
      dailyBaseRightsRemaining: hundredBaseRightsRemaining,
      rewardedRightsRemaining: hundredRewardedRights,
      rewardedAdUsedToday: hundredAdUsed,
      rewardedAdAvailable: !hundredActive && hundredBaseRightsRemaining <= 0 && !hundredAdUsed && hundredRewardedRights <= 0,
      canStart: !hundredActive && (hundredBaseRightsRemaining + hundredRewardedRights > 0),
      nextResetAtMillis: nextUtcDayStartMillis(),
      dayKey: todayKey,
    },
    gameRights: {
      remainingRights: gameRightsRemaining,
      maxRights: GAME_RIGHT_MAX,
      lastRefillTimeMillis: gameRightsAnchor,
      millisUntilNextRight: gameRightsRemaining >= GAME_RIGHT_MAX
        ? 0 : Math.max(0, GAME_RIGHT_REFILL_MS - (now - gameRightsAnchor)),
    },
  };
}

async function readAuthoritativePlayerStateReadMostly(playerId, gameKey = "target_number") {
  if (!pool) return null;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const state = await readAuthoritativePlayerState(client, playerId, gameKey);
    await client.query("COMMIT");
    return state;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function applyTournamentOutcomeInTransaction(
  client,
  playerId,
  won,
  requestedStage,
  gameKey = "target_number",
  playerAlreadyEnsured = false
) {
  void playerAlreadyEnsured;
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const before = await readAuthoritativePlayerState(client, playerId, baseGameKey);
  const currentStage = Math.max(1, Math.min(Number(before.tournament?.currentStage || 1), 8));
  const remainingRights = Math.max(0, Math.min(Number(before.tournament?.remainingRights ?? 3), 3));
  const bank = Math.max(0, Number(before.tournament?.totalScore || 0));
  const completedBefore = before.tournament?.completed === true;
  const entryActive = before.tournament?.entryActive === true;
  const stage = Math.max(1, Math.min(Number(requestedStage || currentStage), 8));
  if (stage !== currentStage || completedBefore || remainingRights <= 0 || !entryActive) {
    const error = new Error("Turnuva aşaması sunucu ilerlemesiyle uyuşmuyor.");
    error.statusCode = 409; error.publicCode = "TOURNAMENT_STATE_MISMATCH"; throw error;
  }

  let nextStage = currentStage;
  let nextRights = remainingRights;
  let nextBank = bank;
  let completed = false;
  let nextEntryActive = entryActive;
  let awardedScore = 0;
  let xpDelta = 0;
  if (won === true) {
    const stageReward = tournamentStageReward(currentStage);
    nextBank = Math.min(MAX_SAFE_SCORE, bank + stageReward);
    xpDelta = tournamentStageXpReward(currentStage);
    completed = currentStage >= 8;
    nextStage = completed ? 8 : currentStage + 1;
    if (completed) { awardedScore = nextBank; nextEntryActive = false; }
  } else if (won === false) {
    nextRights = Math.max(0, remainingRights - 1);
    if (nextRights === 0) {
      awardedScore = bank;
      nextStage = 1; nextRights = 3; nextBank = 0; completed = false; nextEntryActive = false;
    }
  }

  const totalXpAfter = Math.min(2_000_000_000, Number(before.totalXp || 0) + xpDelta);
  const levelSettlement = calculateLevelMilestoneSettlement(totalXpAfter, before.levelRewardClaimedThrough);
  const persistedGeneralDelta = awardedScore + levelSettlement.generalDelta;
  if (persistedGeneralDelta !== 0) {
    await applyGameGeneralScoreDeltaInTransaction(
      client, playerId, baseGameKey, persistedGeneralDelta
    );
  }
  await client.query(
    `UPDATE player_progress SET
       total_xp = $2,
       diamond_balance = LEAST(diamond_balance + $3, 2000000000),
       level_reward_claimed_through = $4,
       updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, totalXpAfter, levelSettlement.diamondDelta, levelSettlement.claimedThroughLevel]
  );
  await client.query(
    `UPDATE player_game_progress SET
       tournament_stage = $3,
       tournament_rights = $4,
       tournament_bank = $5,
       tournament_completed = $6,
       tournament_entry_active = $7,
       updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2`,
    [playerId, baseGameKey, nextStage, nextRights, nextBank, completed, nextEntryActive]
  );

  return {
    ...before,
    gameKey: baseGameKey,
    generalScore: safeScoreNumber(Number(before.generalScore || 0) + persistedGeneralDelta),
    totalXp: totalXpAfter,
    diamondBalance: Math.max(0, Math.min(2_000_000_000, Number(before.diamondBalance || 0) + levelSettlement.diamondDelta)),
    levelRewardClaimedThrough: levelSettlement.claimedThroughLevel,
    levelRewardSettlement: levelSettlement,
    generalDelta: awardedScore,
    infiniteDelta: 0,
    xpDelta,
    awardedScore,
    won,
    tournament: {
      ...before.tournament,
      currentStage: nextStage,
      remainingRights: nextRights,
      totalScore: nextBank,
      completed,
      entryActive: nextEntryActive,
      awardedScore,
    },
  };
}

async function applyTournamentOutcome(playerId, won, requestedStage, gameKey = "target_number") {
  if (!pool || !playerId) return null;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await applyTournamentOutcomeInTransaction(client, playerId, won, requestedStage, gameKey);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

function hundredDifficultyForStage(stageValue) {
  const stage = Math.max(1, Math.min(Number(stageValue || 1), 12));
  return stage <= 4 ? "Medium" : "Hard";
}

async function addPositiveGeneralAndXpInTransaction(client, playerId, generalDelta, xpDelta) {
  const safeGeneral = safeScoreNumber(generalDelta);
  const safeXp = Math.max(0, Math.min(Number(xpDelta || 0), 2_000_000_000));
  if (safeGeneral > 0) {
    await applyLeaderboardScoreDeltaInTransaction(client, playerId, safeGeneral, 0);
  }
  if (safeXp > 0) {
    await client.query(
      `UPDATE player_progress SET
         total_xp = LEAST(total_xp + $2, 2000000000), updated_at = NOW()
       WHERE player_id = $1`,
      [playerId, safeXp]
    );
  }
}

const HUNDRED_ELIMINATION_REWARDS = [
  20,   // 1. aşamada elenirse
  50,   // 2. aşamada elenirse
  100,  // 3. aşamada elenirse
  200,  // 4. aşamada elenirse
  350,  // 5. aşamada elenirse
  600,  // 6. aşamada elenirse
  900,  // 7. aşamada elenirse
  1300, // 8. aşamada elenirse
  1800, // 9. aşamada elenirse
  2500, // 10. aşamada elenirse
  3500, // 11. aşamada elenirse
  5000, // 12. aşamada elenirse
];

const HUNDRED_WIN_REWARD = 10_000;

function hundredEliminationReward(stageValue) {
  const stage = Math.max(1, Math.min(Number(stageValue || 1), HUNDRED_ELIMINATION_REWARDS.length));
  return HUNDRED_ELIMINATION_REWARDS[stage - 1];
}

async function completeHundredStageInTransaction(client, playerId, stageValue, gameKey = "target_number") {
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const before = await readAuthoritativePlayerState(client, playerId, baseGameKey);
  const currentStage = Math.max(1, Math.min(Number(before.hundred?.stage || 1), 12));
  const stage = Math.max(1, Math.min(Number(stageValue || currentStage), 12));
  if (before.hundred?.active !== true || stage !== currentStage) {
    const error = new Error("100 kişilik oyun aşaması sunucu durumuyla uyuşmuyor.");
    error.statusCode = 409; error.publicCode = "HUNDRED_STATE_MISMATCH"; throw error;
  }

  let generalDelta = 0;
  let xpDelta = 0;
  let nextStage = currentStage + 1;
  let runCompleted = false;
  if (currentStage >= 12) {
    generalDelta = HUNDRED_WIN_REWARD;
    xpDelta = 480;
    nextStage = 0;
    runCompleted = true;
  }
  const totalXpAfter = Math.min(2_000_000_000, Number(before.totalXp || 0) + xpDelta);
  const levelSettlement = calculateLevelMilestoneSettlement(totalXpAfter, before.levelRewardClaimedThrough);
  const persistedGeneralDelta = generalDelta + levelSettlement.generalDelta;
  if (persistedGeneralDelta !== 0) await applyGameGeneralScoreDeltaInTransaction(client, playerId, baseGameKey, persistedGeneralDelta);
  await client.query(
    `UPDATE player_progress SET
       total_xp = $2,
       diamond_balance = LEAST(diamond_balance + $3, 2000000000),
       level_reward_claimed_through = $4,
       updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, totalXpAfter, levelSettlement.diamondDelta, levelSettlement.claimedThroughLevel]
  );
  await client.query(
    `UPDATE player_game_progress SET
       hundred_active = $3,
       hundred_stage = $4,
       updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2`,
    [playerId, baseGameKey, !runCompleted, nextStage]
  );

  return {
    ...before,
    gameKey: baseGameKey,
    generalScore: safeScoreNumber(Number(before.generalScore || 0) + persistedGeneralDelta),
    totalXp: totalXpAfter,
    diamondBalance: Math.max(0, Math.min(2_000_000_000, Number(before.diamondBalance || 0) + levelSettlement.diamondDelta)),
    levelRewardClaimedThrough: levelSettlement.claimedThroughLevel,
    levelRewardSettlement: levelSettlement,
    hundred: {
      ...before.hundred,
      active: !runCompleted,
      stage: nextStage,
      rewardedAdAvailable: runCompleted
        ? (before.hundred?.dailyBaseRightsRemaining <= 0 && before.hundred?.rewardedAdUsedToday !== true && Number(before.hundred?.rewardedRightsRemaining || 0) <= 0)
        : false,
      canStart: runCompleted
        ? ((Number(before.hundred?.dailyBaseRightsRemaining || 0) + Number(before.hundred?.rewardedRightsRemaining || 0)) > 0)
        : false,
    },
    generalDelta,
    infiniteDelta: 0,
    xpDelta,
    awardedScore: generalDelta,
    won: runCompleted ? true : null,
    hundredStage: nextStage,
    hundredRunCompleted: runCompleted,
  };
}

async function forfeitHundredRunInTransaction(client, playerId, gameKey = "target_number") {
  const baseGameKey = await ensurePlayerGameProgress(client, playerId, gameKey);
  const before = await readAuthoritativePlayerState(client, playerId, baseGameKey);
  if (before.hundred?.active !== true) {
    return { ...before, generalDelta: 0, infiniteDelta: 0, xpDelta: 0, awardedScore: 0, won: false,
      hundredStage: 0, hundredRunCompleted: true };
  }
  const stage = Math.max(1, Math.min(Number(before.hundred?.stage || 1), 12));
  const activeChallenge = await client.query(
    `SELECT challenge_id FROM secure_game_challenges
     WHERE player_id = $1 AND game_key = $2 AND mode = 'hundred' AND completed_at IS NULL
     ORDER BY created_at DESC LIMIT 1`,
    [playerId, baseGameKey]
  );
  await recordTaskEventInTransaction(client, {
    playerId,
    sourceKey: activeChallenge.rows[0]?.challenge_id ? `challenge:${activeChallenge.rows[0].challenge_id}` : `hundred-forfeit:${baseGameKey}:${stage}:${Date.now()}`,
    eventType: "game", gameKey: baseGameKey, multiplayer: true, won: false,
  });
  const generalDelta = hundredEliminationReward(stage);
  const xpDelta = stage * 40;
  const totalXpAfter = Math.min(2_000_000_000, Number(before.totalXp || 0) + xpDelta);
  const levelSettlement = calculateLevelMilestoneSettlement(totalXpAfter, before.levelRewardClaimedThrough);
  const persistedGeneralDelta = generalDelta + levelSettlement.generalDelta;
  if (persistedGeneralDelta !== 0) await applyGameGeneralScoreDeltaInTransaction(client, playerId, baseGameKey, persistedGeneralDelta);
  await client.query(
    `UPDATE player_progress SET
       total_xp = $2,
       diamond_balance = LEAST(diamond_balance + $3, 2000000000),
       level_reward_claimed_through = $4,
       updated_at = NOW()
     WHERE player_id = $1`,
    [playerId, totalXpAfter, levelSettlement.diamondDelta, levelSettlement.claimedThroughLevel]
  );
  await client.query(
    `UPDATE player_game_progress SET hundred_active = FALSE, hundred_stage = 0, updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2`,
    [playerId, baseGameKey]
  );
  await client.query(
    `UPDATE secure_game_challenges SET
       completed_at = COALESCE(completed_at, NOW()),
       result = CASE WHEN completed_at IS NULL THEN '{"status":"forfeit"}'::jsonb ELSE result END
     WHERE player_id = $1 AND game_key = $2 AND mode = 'hundred' AND completed_at IS NULL`,
    [playerId, baseGameKey]
  );
  return {
    ...before,
    gameKey: baseGameKey,
    generalScore: safeScoreNumber(Number(before.generalScore || 0) + persistedGeneralDelta),
    totalXp: totalXpAfter,
    diamondBalance: Math.max(0, Math.min(2_000_000_000, Number(before.diamondBalance || 0) + levelSettlement.diamondDelta)),
    levelRewardClaimedThrough: levelSettlement.claimedThroughLevel,
    levelRewardSettlement: levelSettlement,
    hundred: { ...before.hundred, active: false, stage: 0,
      rewardedAdAvailable: before.hundred?.dailyBaseRightsRemaining <= 0 && before.hundred?.rewardedAdUsedToday !== true && Number(before.hundred?.rewardedRightsRemaining || 0) <= 0,
      canStart: (Number(before.hundred?.dailyBaseRightsRemaining || 0) + Number(before.hundred?.rewardedRightsRemaining || 0)) > 0 },
    generalDelta, infiniteDelta: 0, xpDelta, awardedScore: generalDelta, won: false,
    hundredStage: 0, hundredRunCompleted: true,
  };
}

function secureRandomInt(minInclusive, maxExclusive) {
  if (maxExclusive <= minInclusive) return minInclusive;
  return crypto.randomInt(minInclusive, maxExclusive);
}

const BOT_SCORE_TIMING_REQUIRED_FINISHES = 5;
const BOT_MIN_FINISH_MS = 1_000;
const BOT_FIRST_FIVE_MIN_MS = 240_000;
const BOT_FIRST_FIVE_MAX_MS = 300_000;
const BOT_UNDER_1000_MIN_MS = 200_000;
const BOT_UNDER_1000_MAX_MS = 300_000;

function tournamentBotSyntheticScoreForStage(stageValue) {
  const stage = Math.max(1, Math.min(Number(stageValue || 1), 8));
  // Turnuva bot hızı yalnız aşamaya bağlıdır. Kullanıcının gerçek puanı, bitirme geçmişi,
  // ilk 5 oyun sayacı, lig veya difficulty bu seçimde HİÇBİR şekilde kullanılmaz.
  // 1-2: <1000, 3-4: 1000-9999, 5-6: 10000-99999, 7: 100000-999999, 8: 1M+.
  if (stage <= 2) return 500;
  if (stage <= 4) return 5_000;
  if (stage <= 6) return 50_000;
  if (stage === 7) return 500_000;
  return 1_000_000;
}

function createTournamentBotPlan(gameKey, stageValue) {
  if(normalizeBaseGameKey(gameKey)==="factor_blocks")return f15BlockPlan({},stageValue);
  if(normalizeBaseGameKey(gameKey)==="mine_field")return mineWrongPlan({},stageValue);
  if(normalizeBaseGameKey(gameKey)==="target_range")return rangeWrongPlan({},stageValue);
  if(normalizeBaseGameKey(gameKey)==="compass_turn")return compassWrongPlan({},stageValue);
  if(normalizeBaseGameKey(gameKey)==="shape_logic")return shapeWrongPlan({},stageValue);
  const config = gameDefinition(gameKey);
  const absoluteMaxMs = Math.max(
    BOT_MIN_FINISH_MS,
    Number(config.roundDurationMs || 300_000) - 1
  );
  const syntheticScore = tournamentBotSyntheticScoreForStage(stageValue);
  const rangeSeconds = botScoreTimingRangeSeconds(config, syntheticScore);
  const safeRange = Array.isArray(rangeSeconds) && rangeSeconds.length >= 2
    ? rangeSeconds
    : botUnder1000TimingRangeSeconds(config);

  // Turnuvada botun normal ikili oyundaki "ilk 5 oyun", masadan ayrılma,
  // bitirememe veya kullanıcı puanı kaynaklı dallarına girmesine izin verme.
  // Bot her aşamada doğrudan o aşamanın puan bandına ait bitirme aralığından süre alır.
  return {
    finishMs: secureBotFinishMsFromSecondRange(safeRange, absoluteMaxMs),
    leaveMs: null,
    tournamentStageLockedTiming: true,
  };
}

function normalizeTwoPlayerFinishProfile(profile = {}) {
  const parsedFinishCount = Number(profile.finishCount || 0);
  const parsedFinishTotalMs = Number(profile.finishTotalMs || 0);
  const finishCount = Number.isFinite(parsedFinishCount)
    ? Math.max(0, Math.floor(parsedFinishCount))
    : 0;
  const finishTotalMs = Number.isFinite(parsedFinishTotalMs)
    ? Math.max(0, Math.floor(parsedFinishTotalMs))
    : 0;
  const parsedScoreCount = Number(profile.scoreCount || 0);
  const parsedScoreTotal = Number(profile.scoreTotal || 0);
  const scoreCount = Number.isFinite(parsedScoreCount) ? Math.max(0, Math.floor(parsedScoreCount)) : 0;
  const scoreTotal = Number.isFinite(parsedScoreTotal) ? Math.max(0, Math.floor(parsedScoreTotal)) : 0;
  const averageFinishMs = finishCount > 0 ? Math.round(finishTotalMs / finishCount) : null;
  const averageScore = scoreCount > 0 ? Math.round(scoreTotal / scoreCount) : null;
  const parsedGeneralScore = Number(profile.generalScore || 0);
  const generalScore = Number.isFinite(parsedGeneralScore)
    ? safeScoreNumber(parsedGeneralScore)
    : 0;
  const parsedBotGameCount = Number(profile.botGameCount || 0);
  const botGameCount = Number.isFinite(parsedBotGameCount)
    ? Math.max(0, Math.min(2_000_000_000, Math.floor(parsedBotGameCount)))
    : 0;
  return { finishCount, finishTotalMs, averageFinishMs, scoreCount, scoreTotal, averageScore, generalScore, botGameCount };
}

async function readTwoPlayerFinishProfileInTransaction(client, playerId, gameKey = "target_number") {
  const normalizedGameKey = normalizeBaseGameKey(gameKey);
  await ensurePlayerGameProgress(client, playerId, normalizedGameKey);
  const result = await client.query(
    `SELECT gp.two_player_finish_count, gp.two_player_finish_total_ms,
            gp.two_player_score_count, gp.two_player_score_total, gp.bot_timing_game_count,
            gp.general_score
     FROM player_game_progress gp
     WHERE gp.player_id = $1 AND gp.game_key = $2
     FOR UPDATE OF gp`,
    [playerId, normalizedGameKey]
  );
  const row = result.rows[0] || {};
  return normalizeTwoPlayerFinishProfile({
    finishCount: row.two_player_finish_count,
    finishTotalMs: row.two_player_finish_total_ms,
    scoreCount: row.two_player_score_count,
    scoreTotal: row.two_player_score_total,
    botGameCount: row.bot_timing_game_count,
    generalScore: row.general_score,
  });
}

async function recordTwoPlayerFinishTimeInTransaction(client, playerId, elapsedMs, roundCountValue = 1, gameKey = "target_number") {
  const parsedElapsedMs = Number(elapsedMs);
  if (!Number.isFinite(parsedElapsedMs) || parsedElapsedMs <= 0) return;
  const roundCount = normalizeRoundCount(roundCountValue);
  const averagePerRoundElapsedMs = parsedElapsedMs / roundCount;
  const safeElapsedMs = Math.max(
    1,
    Math.min(Math.floor(averagePerRoundElapsedMs), gameDefinition(gameKey).roundDurationMs)
  );
  const normalizedGameKey = normalizeBaseGameKey(gameKey);
  await ensurePlayerGameProgress(client, playerId, normalizedGameKey);
  await client.query(
    `UPDATE player_game_progress
     SET two_player_finish_count = LEAST(two_player_finish_count + 1, 2000000000),
         two_player_finish_total_ms = LEAST(
           two_player_finish_total_ms + $2::bigint,
           9223372036854775807::bigint
         ),
         updated_at = NOW()
     WHERE player_id = $1 AND game_key = $3`,
    [playerId, safeElapsedMs, normalizedGameKey]
  );
}

async function recordTwoPlayerScoreInTransaction(client, playerId, scoreValue, gameKey = "merge_5120") {
  const score = safeScoreNumber(scoreValue);
  const normalizedGameKey = normalizeBaseGameKey(gameKey);
  await ensurePlayerGameProgress(client, playerId, normalizedGameKey);
  await client.query(
    `UPDATE player_game_progress
     SET two_player_score_count = LEAST(two_player_score_count + 1, 2000000000),
         two_player_score_total = LEAST(two_player_score_total + $2::bigint, 9223372036854775807::bigint),
         updated_at = NOW()
     WHERE player_id = $1 AND game_key = $3`,
    [playerId, score, normalizedGameKey]
  );
}

async function recordTwoPlayerFinishTime(playerId, elapsedMs, roundCountValue = 1, gameKey = "target_number") {
  if (!pool || !playerId) return;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await ensureAuthenticatedPlayer(client, playerId);
    await recordTwoPlayerFinishTimeInTransaction(client, playerId, elapsedMs, roundCountValue, gameKey);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function incrementAdaptiveBotTimingGameInTransaction(client, playerId, gameKey) {
  const base = normalizeBaseGameKey(gameKey);
  if (base !== "merge_5120" && base !== "digit_hunt" && base !== "animal_value" && base !== "operation_match" && base !== "sets" && base !== "number_route" && !fourGame(base)) return;
  await ensurePlayerGameProgress(client, playerId, base);
  await client.query(
    `UPDATE player_game_progress
     SET bot_timing_game_count = LEAST(bot_timing_game_count + 1, 2000000000),
         updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2`,
    [playerId, base]
  );
}

async function incrementAdaptiveBotTimingGame(playerId, gameKey) {
  if (!pool || !playerId) return;
  const base = normalizeBaseGameKey(gameKey);
  if (base !== "merge_5120" && base !== "digit_hunt" && base !== "animal_value" && base !== "operation_match" && base !== "sets" && base !== "number_route" && !fourGame(base)) return;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await incrementAdaptiveBotTimingGameInTransaction(client, playerId, base);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

/**
 * Bot bitirme aralıkları oyun tanımından ve authoritative ilgili oyunun puanından seçilir.
 * 729 ve Rakam Avı ilk-bitiren yarışında da aynı puan-bantlı yaklaşımı kullanır;
 * geçmiş ortalama bitirme süresi, lig ve difficulty bu iki oyunda hesaba katılmaz.
 */
function secureBotFinishMsFromSecondRange(rangeSeconds, absoluteMaxMs) {
  const minSeconds = Math.max(1, Math.floor(Number(rangeSeconds?.[0] || 1)));
  const maxSeconds = Math.max(minSeconds, Math.floor(Number(rangeSeconds?.[1] || minSeconds)));
  const selectedSeconds = secureRandomInt(minSeconds, maxSeconds + 1);
  // Üst sınır seçilebilsin; timeout ile aynı milisaniyeye düşmemesi için yalnızca 1 ms güvenlik payı bırakılır.
  return Math.max(BOT_MIN_FINISH_MS, Math.min(selectedSeconds * 1000, absoluteMaxMs));
}

function botUnder1000TimingRangeSeconds(config) {
  const configured = config?.botUnder1000TimingSeconds;
  return Array.isArray(configured) && configured.length >= 2
    ? configured
    : [BOT_UNDER_1000_MIN_MS / 1000, BOT_UNDER_1000_MAX_MS / 1000];
}

function botScoreTimingRangeSeconds(config, generalScore) {
  const score = safeScoreNumber(generalScore);
  const timing = config?.botScoreTimingSeconds;

  if (score >= 1_000_000) {
    // Yeni oyunlar tek bir 1 milyon+ aralığı tanımlayabilir; eski oyunların %70/%30 profili korunur.
    if (Array.isArray(timing?.million) && timing.million.length >= 2) return timing.million;
    return secureRandomInt(0, 10_000) < 7_000
      ? timing?.million70
      : timing?.million30;
  }
  if (score >= 100_000) return timing?.hundredThousand;
  if (score >= 10_000) return timing?.tenThousand;
  if (score >= 1_000) return timing?.thousand;
  return botUnder1000TimingRangeSeconds(config);
}

function digitAttackTwoPlayerBotTimingRangeSeconds(config, generalScore) {
  const score = safeScoreNumber(generalScore);
  const timing = config?.twoPlayerBotScoreTimingSeconds;
  if (score >= 1_000_000) return timing?.million || [30, 50];
  if (score >= 100_000) return timing?.hundredThousand || [40, 65];
  if (score >= 10_000) return timing?.tenThousand || [50, 80];
  if (score >= 1_000) return timing?.thousand || [60, 120];
  return config?.twoPlayerBotUnder1000TimingSeconds || [120, 300];
}

function createDigitAttackTwoPlayerBotPlan(config, finishProfile = {}) {
  const profile = normalizeTwoPlayerFinishProfile(finishProfile);
  const absoluteMaxMs = Math.max(BOT_MIN_FINISH_MS, Number(config?.roundDurationMs || 300_000) - 1);
  const range = digitAttackTwoPlayerBotTimingRangeSeconds(config, profile.generalScore);
  const plannedMs = secureBotFinishMsFromSecondRange(range, absoluteMaxMs);

  // Mevcut Rakam Saldırısı davranışları korunur: bot bazen 3 yanlışla kaybedebilir,
  // ayrılabilir veya süre içinde tamamlayamayabilir. Gerçek bir bitiş/kayıp zamanı varsa
  // yine de yukarıdaki puan bandının içinde kalır.
  if (secureRandomInt(0, 10_000) < 2100) {
    return {
      finishMs: plannedMs,
      leaveMs: null,
      forcedLoss: true,
      forcedLossReason: "bot_three_mistakes",
    };
  }
  const roll = secureRandomInt(0, 10_000);
  if (roll < 560) {
    return { finishMs: null, leaveMs: secureRandomInt(0, 120) * 1000 };
  }
  if (roll < 560 + 1070) {
    return { finishMs: null, leaveMs: null };
  }
  return { finishMs: plannedMs, leaveMs: null };
}

function createTwoPlayerBotFinishMs(finishProfile = {}, gameKey = "target_number") {
  const profile = normalizeTwoPlayerFinishProfile(finishProfile);
  const config = gameDefinition(gameKey);
  const absoluteMaxMs = Math.max(BOT_MIN_FINISH_MS, Number(config.roundDurationMs || 300_000) - 1);

  // Oran Orantı'da kullanıcının puanı 10 bin ve üzerindeyse istenen yeni bantlar
  // ilk bot maçından itibaren doğrudan geçerlidir. 10 bin altındaki puanlarda ise
  // mevcut ilk-5 ve eski düşük-puan davranışı aynen korunur.
  if (normalizeBaseGameKey(gameKey) === "ratio_proportion" && profile.generalScore >= 10_000) {
    const ratioRange = botScoreTimingRangeSeconds(config, profile.generalScore);
    if (Array.isArray(ratioRange) && ratioRange.length >= 2) {
      return secureBotFinishMsFromSecondRange(ratioRange, absoluteMaxMs);
    }
  }

  // Mevcut oyun-bazlı finishCount yalnız ilk 5 kalibrasyon karşılaşmasını saymak için kullanılır.
  // Oyuncunun averageFinishMs değeri hiçbir koşulda bot süresine etki etmez.
  const calibrationCount = (config.key === "animal_value" || config.key === "operation_match" || config.key === "sets" || (fourGame(config.key) && config.key !== "fixed_chain")) ? profile.botGameCount : profile.finishCount;
  if (calibrationCount < BOT_SCORE_TIMING_REQUIRED_FINISHES) {
    const configuredFirstFive = config?.botFirstFiveTimingSeconds;
    if (Array.isArray(configuredFirstFive) && configuredFirstFive.length >= 2) {
      return secureBotFinishMsFromSecondRange(configuredFirstFive, absoluteMaxMs);
    }
    return secureRandomInt(
      Math.min(BOT_FIRST_FIVE_MIN_MS, absoluteMaxMs),
      Math.min(BOT_FIRST_FIVE_MAX_MS, absoluteMaxMs) + 1
    );
  }

  const rangeSeconds = botScoreTimingRangeSeconds(config, profile.generalScore);
  if (!Array.isArray(rangeSeconds) || rangeSeconds.length < 2) {
    // Tanımsız bir puan profili oyunun 1000-altı güvenli yavaş profiline düşer.
    return secureBotFinishMsFromSecondRange(botUnder1000TimingRangeSeconds(config), absoluteMaxMs);
  }
  return secureBotFinishMsFromSecondRange(rangeSeconds, absoluteMaxMs);
}

function createSecureTwoPlayerBotPlan(gameKey, difficulty, finishProfile = {}) {
  const cannotFinishBps = difficulty === "Hard" ? 2530 : 1070;
  const roll = secureRandomInt(0, 10000);
  if (roll < 560) {
    return { finishMs: null, leaveMs: secureRandomInt(0, 120) * 1000 };
  }
  if (roll < 560 + cannotFinishBps) {
    return { finishMs: null, leaveMs: null };
  }

  return {
    finishMs: createTwoPlayerBotFinishMs(finishProfile, gameKey),
    leaveMs: null,
  };
}

function isScoreBasedGameKey(gameKey) {
  const base = normalizeBaseGameKey(gameKey);
  // Legacy/100 kişilik ve sonsuz sonuç alanlarında bu iki oyun skor verisi taşımaya devam eder.
  return base === "merge_5120" || base === "digit_hunt";
}

function isRealtimeScoreBasedGameKey(gameKey) {
  normalizeBaseGameKey(gameKey);
  // Normal ikili/arkadaş/turnuva gerçek-zamanlı yarışta artık skor karşılaştırması yoktur.
  return false;
}

function isUntimedSingleRunGameKey(gameKey) {
  const base = normalizeBaseGameKey(gameKey);
  return base === "merge_5120" || base === "digit_hunt" || base === "digit_attack" || base === "number_route" || base === "target_range" || base === "factor_blocks";
}

function isFirstFinishRaceGameKey(gameKey) {
  const base = normalizeBaseGameKey(gameKey);
  return base === "merge_5120" || base === "digit_hunt";
}

function createScoreDrivenFirstFinishBotMs(finishProfile = {}, gameKey = "merge_5120") {
  const profile = normalizeTwoPlayerFinishProfile(finishProfile);
  const config = gameDefinition(gameKey);
  const absoluteMaxMs = Math.max(BOT_MIN_FINISH_MS, Number(config.roundDurationMs || 600_000) - 1);

  // 729 ve Rakam Avı için ilk 5 BOT karşılaşması özel yavaş kalibrasyon profilidir.
  // Sayaç maç başlatılırken artırıldığı için 0..4 değerleri tam olarak ilk beş oyunu temsil eder.
  if (profile.botGameCount < 5) {
    const firstFiveRange = config?.botFirstFiveTimingSeconds;
    if (Array.isArray(firstFiveRange) && firstFiveRange.length >= 2) {
      return secureBotFinishMsFromSecondRange(firstFiveRange, absoluteMaxMs);
    }
  }

  const rangeSeconds = botScoreTimingRangeSeconds(config, profile.generalScore);
  if (!Array.isArray(rangeSeconds) || rangeSeconds.length < 2) {
    return secureBotFinishMsFromSecondRange(botUnder1000TimingRangeSeconds(config), absoluteMaxMs);
  }
  return secureBotFinishMsFromSecondRange(rangeSeconds, absoluteMaxMs);
}

function createGameAwareBotPlan(gameKey, difficulty, finishProfile = {}, botContext = "two_player") {
  const config = gameDefinition(gameKey);
  const baseGameKey = normalizeBaseGameKey(gameKey);

  if (baseGameKey === "merge_5120" || baseGameKey === "digit_hunt") {
    // 729 ve Rakam Avı ilk-bitiren yarışıdır. Botun bitirme zamanı yalnız oyuncunun
    // authoritative ilgili oyun puanı bandından seçilir; geçmiş ortalama, lig ve difficulty kullanılmaz.
    return {
      finishMs: createScoreDrivenFirstFinishBotMs(finishProfile, baseGameKey),
      leaveMs: null,
      scoreDrivenFirstFinishRace: true,
    };
  }

  if (baseGameKey === "factor_blocks") return f15BlockPlan(finishProfile,botContext==="tournament"?1:null);
  if (baseGameKey === "number_route") return routeBotPlan(finishProfile,botContext);
  if (baseGameKey === "target_range") return rangeWrongPlan(finishProfile,botContext==="tournament"?1:null,difficulty);
  if (baseGameKey === "compass_turn") return compassWrongPlan(finishProfile,botContext==="tournament"?1:null,difficulty);
  if (baseGameKey === "shape_logic") return shapeWrongPlan(finishProfile,botContext==="tournament"?1:null);
  if (baseGameKey === "mine_field") return mineWrongPlan(finishProfile,botContext==="tournament"?1:null,difficulty);
  if (baseGameKey === "digit_attack" && botContext === "two_player") {
    return createDigitAttackTwoPlayerBotPlan(config, finishProfile);
  }

  // Oyuna özel yanlış/başarısız bot davranışları korunur; diğer oyunların eski bot sistemi değişmez.
  const wrongShortestPathRoute = baseGameKey === "shortest_path" && secureRandomInt(0, 10000) < 2100;
  const digitAttackForcedLoss = baseGameKey === "digit_attack" && secureRandomInt(0, 10000) < 2100;
  const digitAttackLossMaxMs = Math.max(28_000, Math.min(70_000, Number(config.roundDurationMs || 300_000) - 1));
  const plan = wrongShortestPathRoute
    ? {
        finishMs: createTwoPlayerBotFinishMs(finishProfile, gameKey),
        leaveMs: null,
        wrongRoute: true,
      }
    : digitAttackForcedLoss
      ? {
          finishMs: secureRandomInt(28_000, digitAttackLossMaxMs + 1),
          leaveMs: null,
          forcedLoss: true,
          forcedLossReason: "bot_three_mistakes",
        }
      : createSecureTwoPlayerBotPlan(gameKey, difficulty, finishProfile);

  if (plan.finishMs === null || plan.finishMs === undefined) return plan;
  const absoluteMaxMs = Math.max(BOT_MIN_FINISH_MS, Number(config.roundDurationMs || 300_000) - 1);
  if (plan.forcedLoss === true) {
    return {
      ...plan,
      finishMs: Math.max(28_000, Math.min(Number(plan.finishMs), absoluteMaxMs)),
    };
  }
  return {
    ...plan,
    finishMs: Math.max(BOT_MIN_FINISH_MS, Math.min(Number(plan.finishMs), absoluteMaxMs)),
  };
}

function botPlanTimeMs(value) {
  if (value === null || value === undefined || value === "") return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

function botGameplayElapsedMs(plan, elapsedMs) {
  const startDelayMs = Math.max(0, Number(plan?.startDelayMs || 0));
  return Math.max(0, Number(elapsedMs || 0) - startDelayMs);
}

function botOutcomeForElapsed(plan, elapsedMs, solvedByPlayer) {
  const gameplayElapsedMs = botGameplayElapsedMs(plan, elapsedMs);
  if (plan?.scoreBased === true) {
    const roundDurationMs = Math.max(1_000, Number(plan?.roundDurationMs || 300_000));
    if (gameplayElapsedMs >= roundDurationMs) {
      // Legacy skor-planı taşıyan eski bir challenge süre sonuna kadar sonuçlanmadıysa botun
      // pozitif skoru karşısında hükmen kaybeder; bağlantıyı keserek beraberlik kazanılamaz.
      return { resolvable: true, won: false, reason: "lower_score" };
    }
    return { resolvable: false, won: null, reason: "score_round_active" };
  }
  const leaveMs = botPlanTimeMs(plan?.leaveMs);
  const finishMs = botPlanTimeMs(plan?.finishMs);
  if (leaveMs !== null && gameplayElapsedMs >= leaveMs) {
    return { resolvable: true, won: true, reason: "bot_left" };
  }
  if (finishMs !== null && gameplayElapsedMs >= finishMs) {
    if (plan?.wrongRoute === true) {
      return { resolvable: true, won: true, reason: "bot_wrong_route" };
    }
    if (plan?.forcedLoss === true) {
      return { resolvable: true, won: true, reason: safeText(plan.forcedLossReason, "bot_failed", 48) };
    }
    return { resolvable: true, won: false, reason: "bot_finished" };
  }
  if (solvedByPlayer) {
    return { resolvable: true, won: true, reason: "player_solved_first" };
  }
  return { resolvable: false, won: null, reason: "too_early" };
}

function twoPlayerBotRewards(difficulty, won, wagerPoints = 0) {
  const hard = secureDifficulty(difficulty) === "Hard";
  const points = Math.max(minimumTwoPlayerStake(difficulty), Math.floor(Number(wagerPoints || 0)));
  return {
    generalDelta: won ? points : -points,
    infiniteDelta: 0,
    xpDelta: won ? (hard ? 30 : 20) : 0,
  };
}

function compactChallengeResult(response) {
  return {
    status: "completed",
    summary: {
      generalDelta: Number(response?.generalDelta || 0),
      infiniteDelta: Number(response?.infiniteDelta || 0),
      xpDelta: Number(response?.xpDelta || 0),
      won: response?.won === null || response?.won === undefined ? null : response.won === true,
      outcomeReason: response?.outcomeReason || null,
      elapsedServerMs: Math.max(0, Number(response?.elapsedServerMs || 0)),
      awardedScore: Math.max(0, Number(response?.awardedScore || 0)),
      hundredStage: Math.max(0, Number(response?.hundredStage || 0)),
      hundredRunCompleted: response?.hundredRunCompleted === true,
      runScore: Math.max(0, Number(response?.runScore || 0)),
      gameKey: normalizeBaseGameKey(response?.gameKey),
      gameInfiniteScore: Math.max(0, Number(response?.gameInfiniteScore || 0)),
    },
  };
}

async function rebuildStoredChallengeResponseInTransaction(client, playerId, storedResult) {
  // Eski deploy'larda result.response tam cevap içeriyordu; migration gerektirmeden onu desteklemeye devam et.
  if (storedResult?.response) return storedResult.response;
  const summary = storedResult?.summary;
  if (!summary || storedResult?.status !== "completed") return null;
  const state = await readAuthoritativePlayerState(client, playerId, summary.gameKey || "target_number");
  return {
    ok: true,
    generalDelta: Number(summary.generalDelta || 0),
    infiniteDelta: Number(summary.infiniteDelta || 0),
    xpDelta: Number(summary.xpDelta || 0),
    ...state,
    runScore: Math.max(0, Number(state.runScore || summary.runScore || 0)),
    won: summary.won === null || summary.won === undefined ? null : summary.won === true,
    outcomeReason: summary.outcomeReason || null,
    elapsedServerMs: Math.max(0, Number(summary.elapsedServerMs || 0)),
    awardedScore: Math.max(0, Number(summary.awardedScore || 0)),
    hundredStage: Math.max(0, Number(summary.hundredStage || 0)),
    hundredRunCompleted: summary.hundredRunCompleted === true,
  };
}

function safeTwoPlayerFinishSample(elapsedMs, roundCountValue = 1, gameKey = "target_number") {
  const parsedElapsedMs = Number(elapsedMs);
  if (!Number.isFinite(parsedElapsedMs) || parsedElapsedMs <= 0) return null;
  const roundCount = normalizeRoundCount(roundCountValue);
  const roundLimitMs = gameDefinition(gameKey).roundDurationMs;
  return Math.max(1, Math.min(Math.floor(parsedElapsedMs / roundCount), roundLimitMs));
}

async function applyTwoPlayerBotRewardsInTransaction(
  client,
  playerId,
  rewards,
  { finishElapsedMs = null, finishRoundCount = 1, gameKey = "target_number" } = {}
) {
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const before = await readAuthoritativePlayerState(client, playerId, baseGameKey);
  const safeXpDelta = Math.max(0, Math.min(Number(rewards?.xpDelta || 0), 2_000_000_000));
  const totalXpAfter = Math.min(2_000_000_000, Math.max(0, Number(before.totalXp || 0)) + safeXpDelta);
  const levelSettlement = calculateLevelMilestoneSettlement(
    totalXpAfter,
    before.levelRewardClaimedThrough
  );
  const gameGeneralDelta = Number(rewards?.generalDelta || 0);
  const persistedGeneralDelta = gameGeneralDelta + levelSettlement.generalDelta;
  const finishSampleMs = safeTwoPlayerFinishSample(finishElapsedMs, finishRoundCount, baseGameKey);

  if (persistedGeneralDelta !== 0) {
    await applyGameGeneralScoreDeltaInTransaction(
      client, playerId, baseGameKey, persistedGeneralDelta
    );
  }

  await client.query(
    `UPDATE player_progress
     SET total_xp = $2,
         diamond_balance = LEAST(diamond_balance + $3, 2000000000),
         level_reward_claimed_through = $4,
         updated_at = NOW()
     WHERE player_id = $1`,
    [
      playerId,
      totalXpAfter,
      levelSettlement.diamondDelta,
      levelSettlement.claimedThroughLevel,
    ]
  );

  if (finishSampleMs !== null) {
    await ensurePlayerGameProgress(client, playerId, baseGameKey);
    await client.query(
      `UPDATE player_game_progress
       SET two_player_finish_count = LEAST(two_player_finish_count + 1, 2000000000),
           two_player_finish_total_ms = LEAST(
             two_player_finish_total_ms + $3::bigint,
             9223372036854775807::bigint
           ),
           updated_at = NOW()
       WHERE player_id = $1 AND game_key = $2`,
      [playerId, baseGameKey, finishSampleMs]
    );
  }

  return {
    ...before,
    gameKey: baseGameKey,
    generalScore: safeScoreNumber(Number(before.generalScore || 0) + persistedGeneralDelta),
    totalXp: totalXpAfter,
    diamondBalance: Math.max(0, Math.min(2_000_000_000,
      Number(before.diamondBalance || 0) + levelSettlement.diamondDelta)),
    levelRewardClaimedThrough: levelSettlement.claimedThroughLevel,
    levelRewardSettlement: levelSettlement,
    generalDelta: gameGeneralDelta,
    infiniteDelta: 0,
    xpDelta: safeXpDelta,
  };
}

async function settleTwoPlayerBotChallengeAsDrawInTransaction(
  client,
  challenge,
  playerId,
  gameKey = challenge?.game_key || "target_number",
  elapsedServerMs = Math.max(0, Date.now() - new Date(challenge.created_at).getTime())
) {
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const state = await readAuthoritativePlayerState(client, playerId, baseGameKey);
  const response = {
    ok: true,
    gameKey: baseGameKey,
    generalDelta: 0,
    infiniteDelta: 0,
    xpDelta: 0,
    ...state,
    won: null,
    outcomeReason: "time_draw",
    elapsedServerMs,
  };

  await recordTaskEventInTransaction(client, {
    playerId,
    sourceKey: `challenge:${challenge.challenge_id}`,
    eventType: "game",
    gameKey: baseGameKey,
    multiplayer: true,
    won: false,
  });

  await client.query(
    `UPDATE secure_game_challenges
     SET completed_at = NOW(), result = $2::jsonb
     WHERE challenge_id = $1 AND completed_at IS NULL`,
    [challenge.challenge_id, JSON.stringify(compactChallengeResult(response))]
  );
  return response;
}

async function settleBotChallengeAsForfeitInTransaction(client, challenge, playerId, gameKey = challenge?.game_key || "target_number") {
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const elapsedServerMs = Math.max(0, Date.now() - new Date(challenge.created_at).getTime());
  let response;
  if (challenge.mode === "tournament_bot") {
    const tournamentResult = await applyTournamentOutcomeInTransaction(
      client, playerId, false, Number(challenge.stage), baseGameKey
    );
    response = {
      ok: true,
      gameKey: baseGameKey,
      ...tournamentResult,
      runScore: tournamentResult.runScore || 0,
      won: false,
      outcomeReason: "player_forfeit",
      elapsedServerMs,
    };
  } else {
    const rewards = twoPlayerBotRewards(challenge.difficulty, false, challenge.wager_points);
    const state = await applyTwoPlayerBotRewardsInTransaction(client, playerId, rewards, { gameKey: baseGameKey });
    response = {
      ok: true,
      gameKey: baseGameKey,
      ...state,
      won: false,
      outcomeReason: "player_forfeit",
      elapsedServerMs,
    };
  }
  await recordTaskEventInTransaction(client, {
    playerId,
    sourceKey: `challenge:${challenge.challenge_id}`,
    eventType: "game",
    gameKey: baseGameKey,
    multiplayer: true,
    won: false,
  });
  await client.query(
    `UPDATE secure_game_challenges SET completed_at = NOW(), result = $2::jsonb
     WHERE challenge_id = $1 AND completed_at IS NULL`,
    [challenge.challenge_id, JSON.stringify(compactChallengeResult(response))]
  );
  return response;
}

function validateEqualSumChallengeAnswer(puzzle, numberSlotsRaw) {
  const target = Number(puzzle?.target);
  const grid = Array.isArray(numberSlotsRaw) ? numberSlotsRaw.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  const poolNumbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  if (!Number.isInteger(target) || target < 12 || target > 50) return false;
  if (grid.length !== 16 || initialGrid.length !== 16 || poolNumbers.length !== 8) return false;
  if (!grid.every(Number.isInteger)) return false;

  const usedMovable = [];
  for (let index = 0; index < 16; index += 1) {
    const fixed = initialGrid[index];
    if (fixed !== null && fixed !== undefined) {
      if (!Number.isInteger(Number(fixed)) || grid[index] !== Number(fixed)) return false;
    } else {
      usedMovable.push(grid[index]);
    }
  }
  const expected = [...poolNumbers].sort((a, b) => a - b);
  const actual = [...usedMovable].sort((a, b) => a - b);
  if (expected.length !== actual.length || !expected.every((value, index) => value === actual[index])) return false;

  const lines = [];
  for (let row = 0; row < 4; row += 1) lines.push(grid.slice(row * 4, row * 4 + 4));
  for (let col = 0; col < 4; col += 1) lines.push([grid[col], grid[4 + col], grid[8 + col], grid[12 + col]]);
  if (!lines.every((line) => lineHasFourDistinctValues(line) && line.reduce((sum, value) => sum + value, 0) === target)) return false;
  const signatures = lines.map((line) => line.join(","));
  return new Set(signatures).size === signatures.length;
}

function normalizeGameAnswer(numberSlotsRaw, operatorsRaw, answerRaw) {
  const answer = answerRaw && typeof answerRaw === "object" && !Array.isArray(answerRaw)
    ? { ...answerRaw }
    : {};
  if (!Array.isArray(answer.numberSlots) && Array.isArray(numberSlotsRaw)) {
    answer.numberSlots = numberSlotsRaw;
  }
  if (!Array.isArray(answer.operators) && Array.isArray(operatorsRaw)) {
    answer.operators = operatorsRaw;
  }
  return answer;
}

function validateTargetNumberChallengeAnswer(puzzle, answer = {}) {
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const numberSlots = Array.isArray(answer.numberSlots) ? answer.numberSlots.map(Number) : [];
  const operators = Array.isArray(answer.operators) ? answer.operators.map(String) : [];
  if (numberSlots.length !== numbers.length || operators.length !== numbers.length - 1) return false;
  const sorted = [...numberSlots].sort((a, b) => a - b);
  if (!sorted.every((value, index) => Number.isInteger(value) && value === index)) return false;
  const orderedNumbers = numberSlots.map((index) => numbers[index]);
  const result = evaluateExpression(orderedNumbers, operators);
  return result !== null && Math.abs(result - Number(puzzle.target)) < 0.0001;
}


const DIGIT_ATTACK_REQUIRED_HITS = 20;
const DIGIT_ATTACK_MAX_MISTAKES = 3;
const DIGIT_ATTACK_WAVE_COUNT = 20;
const DIGIT_ATTACK_WAVE_STRIDE = 6;
const DIGIT_ATTACK_FLOW_WAVE_MS = 4_500;

function digitAttackApply(baseValue, operationValue, operandValue) {
  const base = Number(baseValue);
  const operation = Number(operationValue);
  const operand = Number(operandValue);
  if (!Number.isInteger(base) || !Number.isInteger(operation) || !Number.isInteger(operand)) return null;
  if (operation === 0) return base + operand;
  if (operation === 1) return base - operand;
  if (operation === 2) return base * operand;
  if (operation === 3) return operand !== 0 && base % operand === 0 ? base / operand : null;
  return null;
}

function digitAttackDecodeWaves(numbersRaw) {
  const numbers = Array.isArray(numbersRaw) ? numbersRaw.map(Number) : [];
  if (numbers.length < DIGIT_ATTACK_WAVE_STRIDE || numbers.length % DIGIT_ATTACK_WAVE_STRIDE !== 0) return null;
  const waves = [];
  for (let offset = 0; offset < numbers.length; offset += DIGIT_ATTACK_WAVE_STRIDE) {
    waves.push({
      base: numbers[offset],
      target: numbers[offset + 1],
      operation: numbers[offset + 2],
      operands: numbers.slice(offset + 3, offset + 6),
    });
  }
  return waves;
}

function digitAttackCorrectLane(wave) {
  if (!wave || !Array.isArray(wave.operands)) return -1;
  const matches = wave.operands
    .map((operand, lane) => digitAttackApply(wave.base, wave.operation, operand) === wave.target ? lane : -1)
    .filter((lane) => lane >= 0);
  return matches.length === 1 ? matches[0] : -1;
}

function digitAttackEndlessHash(seedValue, waveIndexValue, saltValue) {
  const modulus = 2_147_483_647;
  const seed = Math.max(1, Math.min(1_000_000, Math.floor(Number(seedValue) || 1)));
  const waveIndex = Math.max(0, Math.floor(Number(waveIndexValue) || 0));
  const salt = Math.floor(Number(saltValue) || 0);
  const index = waveIndex + 1;
  const raw = seed * 1_000_003 +
    index * 97_409 +
    (salt + 1) * 65_537 +
    index * (salt + 3) * 31;
  return raw % modulus;
}

function digitAttackEndlessCorrectCandidates(base, operation, advanced) {
  const minTarget = advanced ? 1 : 4;
  const maxTarget = advanced ? 200 : 99;
  const minCorrect = operation <= 1 ? 9 : 2;
  const maxCorrect = operation <= 1
    ? (advanced ? 50 : 25)
    : (advanced ? 8 : 5);
  const candidates = [];
  for (let operand = minCorrect; operand <= maxCorrect; operand += 1) {
    const target = digitAttackApply(base, operation, operand);
    if (Number.isInteger(target) && target !== base && target >= minTarget && target <= maxTarget) {
      candidates.push(operand);
    }
  }
  return candidates;
}

function digitAttackGenerateEndlessWave(seed, waveIndex, base) {
  const advanced = waveIndex >= 100;
  const operationStart = digitAttackEndlessHash(seed, waveIndex, 0) % 4;
  for (let offset = 0; offset < 4; offset += 1) {
    const operation = (operationStart + offset) % 4;
    const candidates = digitAttackEndlessCorrectCandidates(base, operation, advanced);
    if (candidates.length === 0) continue;
    const candidateIndex = digitAttackEndlessHash(seed, waveIndex, 10 + operation) % candidates.length;
    const correctOperand = candidates[candidateIndex];
    const target = digitAttackApply(base, operation, correctOperand);
    if (!Number.isInteger(target)) continue;
    const radius = advanced ? (operation <= 1 ? 10 : 5) : 2;
    const minimum = advanced ? (operation <= 1 ? 5 : 2) : 1;
    const deltas = [];
    for (let delta = -radius; delta <= radius; delta += 1) {
      if (delta !== 0) deltas.push(delta);
    }
    if (deltas.length === 0) continue;
    const rotation = digitAttackEndlessHash(seed, waveIndex, 20 + operation) % deltas.length;
    const rotated = deltas.slice(rotation).concat(deltas.slice(0, rotation));
    const wrongOperands = [];
    for (const delta of rotated) {
      const candidate = correctOperand + delta;
      if (candidate < minimum || candidate === correctOperand) continue;
      if (digitAttackApply(base, operation, candidate) === target) continue;
      if (!wrongOperands.includes(candidate)) wrongOperands.push(candidate);
      if (wrongOperands.length === 2) break;
    }
    if (wrongOperands.length !== 2) continue;
    const correctLane = digitAttackEndlessHash(seed, waveIndex, 30) % 3;
    const wrongs = digitAttackEndlessHash(seed, waveIndex, 31) % 2 === 0
      ? wrongOperands
      : [...wrongOperands].reverse();
    const operands = [0, 0, 0];
    operands[correctLane] = correctOperand;
    let wrongIndex = 0;
    for (let lane = 0; lane < 3; lane += 1) {
      if (lane === correctLane) continue;
      operands[lane] = wrongs[wrongIndex++];
    }
    return { base, target, operation, operands };
  }
  return null;
}

function isEndlessDigitAttackPuzzle(puzzle) {
  const seed = Number(puzzle?.digitAttackInfiniteSeed);
  const initialBase = Number(puzzle?.digitAttackInitialBase);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  return Number(puzzle?.target) === 0 &&
    Number.isInteger(seed) && seed >= 1 && seed <= 1_000_000 &&
    Number.isInteger(initialBase) && initialBase >= 4 && initialBase <= 10 &&
    (numbers.length === 0 || (numbers.length === 1 && numbers[0] === initialBase));
}

function isDigitAttackPuzzleEncodingValid(puzzle) {
  if (isEndlessDigitAttackPuzzle(puzzle)) return true;
  const waves = digitAttackDecodeWaves(puzzle?.numbers);
  if (!waves) return false;
  const infiniteRun = waves.length > DIGIT_ATTACK_WAVE_COUNT;
  if (Number(puzzle?.target) !== (infiniteRun ? waves.length : DIGIT_ATTACK_REQUIRED_HITS)) return false;
  const operationCounts = [0,0,0,0];
  let previousTarget=null;
  for (let index=0; index<waves.length; index+=1) {
    const wave=waves[index];
    if (!Number.isInteger(wave.base)) return false;
    if (index===0 && (wave.base<4 || wave.base>10)) return false;
    if (index>0 && wave.base!==previousTarget) return false;
    if (!Number.isInteger(wave.target) || wave.target===wave.base) return false;
    if (!Number.isInteger(wave.operation) || wave.operation<0 || wave.operation>3) return false;
    if (!Array.isArray(wave.operands) || wave.operands.length!==3 || new Set(wave.operands).size!==3) return false;
    const correctLane=digitAttackCorrectLane(wave); if (correctLane<0) return false;
    const correct=wave.operands[correctLane];
    const advanced=infiniteRun && index>=100;
    if (advanced) {
      if (wave.base < 1 || wave.base > 200 || wave.target < 1 || wave.target > 200) return false;
    } else if (wave.base < 4 || wave.base >= 100 || wave.target < 4 || wave.target >= 100) return false;
    const correctAllowed=wave.operation<=1 ? (correct>=9 && correct<=(advanced?50:25)) : (correct>=2 && correct<=(advanced?8:5));
    if (!correctAllowed) return false;
    const radius=advanced ? (wave.operation<=1?10:5) : 2;
    const minimum=advanced ? (wave.operation<=1?5:2) : 1;
    if (wave.operands.some((operand,lane)=> lane!==correctLane && (!Number.isInteger(operand) || operand<minimum || Math.abs(operand-correct)<1 || Math.abs(operand-correct)>radius))) return false;
    previousTarget=wave.target; operationCounts[wave.operation]+=1;
  }
  return infiniteRun ? waves.length>=101 : operationCounts.every((count)=>count===DIGIT_ATTACK_WAVE_COUNT/4);
}

function digitAttackNearbyOperands(base, operation, correctOperand, target) {
  // Yanlış iki taş doğru operandın en fazla 2 eksiği/fazlasıdır.
  const deltas = shuffled([-1, 1, -2, 2]);
  const result = [correctOperand];
  for (const delta of deltas) {
    const candidate = correctOperand + delta;
    if (candidate < 1 || candidate > 40 || result.includes(candidate)) continue;
    if (digitAttackApply(base, operation, candidate) === target) continue;
    result.push(candidate);
    if (result.length === 3) break;
  }
  return result.length === 3 ? shuffled(result) : null;
}

function digitAttackCanUseOperation(base, operation) {
  if (!Number.isInteger(base) || base < 4 || base >= 100) return false;
  if (operation === 0) return base <= 90; // Doğru toplama operandı +9..+25 ve hedef <100.
  if (operation === 1) return base >= 13; // Doğru çıkarma operandı -9..-25 ve hedef >=4.
  if (operation === 2) return base <= 49; // Doğru çarpan ×2..×5 ve hedef <100.
  if (operation === 3) {
    // Doğru bölen ÷2..÷5; bölüm de sonraki alt sayı olacağı için en az 4 olmalı.
    for (let divisor = 2; divisor <= 5; divisor += 1) {
      if (base % divisor === 0 && base / divisor >= 4) return true;
    }
    return false;
  }
  return false;
}

function generateDigitAttackWaveFromBase(base, operation, nextOperation = null) {
  let candidates = [];
  if (operation === 0) {
    const maxOperand = Math.min(25, 99 - base);
    candidates = maxOperand >= 9
      ? Array.from({ length: maxOperand - 8 }, (_, index) => index + 9)
      : [];
  } else if (operation === 1) {
    const maxOperand = Math.min(25, base - 4);
    candidates = maxOperand >= 9
      ? Array.from({ length: maxOperand - 8 }, (_, index) => index + 9)
      : [];
  } else if (operation === 2) {
    const maxOperand = Math.min(5, Math.floor(99 / base));
    candidates = maxOperand >= 2
      ? Array.from({ length: maxOperand - 1 }, (_, index) => index + 2)
      : [];
  } else if (operation === 3) {
    candidates = [2, 3, 4, 5]
      .filter((operand) => base % operand === 0 && base / operand >= 4);
  }

  for (const correctOperand of shuffled(candidates)) {
    const target = digitAttackApply(base, operation, correctOperand);
    if (!Number.isInteger(target) || target < 4 || target >= 100 || target === base) continue;
    if (nextOperation !== null && !digitAttackCanUseOperation(target, nextOperation)) continue;
    const operands = digitAttackNearbyOperands(base, operation, correctOperand, target);
    if (!operands) continue;
    const wave = { base, target, operation, operands };
    if (digitAttackCorrectLane(wave) < 0) continue;
    return wave;
  }
  return null;
}


function digitAttackAdvancedNearbyOperands(base, operation, correctOperand, target) {
  const radius = operation === 0 || operation === 1 ? 10 : 5;
  const minimum = operation === 0 || operation === 1 ? 5 : 2;
  const candidates = shuffled(Array.from({ length: radius * 2 + 1 }, (_,i)=>i-radius).filter((d)=>d!==0));
  const result=[correctOperand];
  for (const delta of candidates) {
    const candidate=correctOperand+delta;
    if (candidate < minimum || result.includes(candidate)) continue;
    if (digitAttackApply(base, operation, candidate) === target) continue;
    result.push(candidate);
    if (result.length===3) break;
  }
  return result.length===3 ? shuffled(result) : null;
}
function generateInfiniteDigitAttackWave(base, advanced) {
  const operations = shuffled([0,1,2,3]);
  for (const operation of operations) {
    const minCorrect = operation <= 1 ? 9 : 2;
    const maxCorrect = advanced ? (operation <= 1 ? 50 : 8) : (operation <= 1 ? 25 : 5);
    const candidates = shuffled(Array.from({ length:maxCorrect-minCorrect+1 },(_,i)=>minCorrect+i));
    for (const correctOperand of candidates) {
      const target=digitAttackApply(base,operation,correctOperand);
      const minTarget = advanced ? 1 : 4;
      const maxTarget = advanced ? 200 : 99;
      if (!Number.isInteger(target) || target < minTarget || target > maxTarget || target===base) continue;
      if (operation===3 && base%correctOperand!==0) continue;
      const operands=advanced
        ? digitAttackAdvancedNearbyOperands(base,operation,correctOperand,target)
        : digitAttackNearbyOperands(base,operation,correctOperand,target);
      if (!operands) continue;
      return {base,target,operation,operands};
    }
  }
  return null;
}
function generateInfiniteDigitAttackPuzzle() {
  const seed = secureRandomInt(1, 1_000_001);
  const initialBase = secureRandomInt(4, 11);
  return {
    difficulty: "Standard",
    target: 0,
    numbers: [initialBase],
    gameKey: "digit_attack",
    initialGrid: [],
    infiniteStage: 1,
    digitAttackInfiniteSeed: seed,
    digitAttackInitialBase: initialBase,
  };
}

function generateDigitAttackPuzzle() {
  // Dört işlemin her biri tam 5 kez bulunur. İşlem sırası rastgele kalır; fakat
  // hedef bir sonraki dalganın alt sayısı olduğundan zincirin tamamı birlikte üretilir.
  for (let puzzleAttempt = 0; puzzleAttempt < 2500; puzzleAttempt += 1) {
    const operations = shuffled(Array.from({ length: 5 }, () => [0, 1, 2, 3]).flat());
    let base = secureRandomInt(4, 11);
    const waves = [];
    let failed = false;

    for (let index = 0; index < operations.length; index += 1) {
      const operation = operations[index];
      const nextOperation = index + 1 < operations.length ? operations[index + 1] : null;
      if (!digitAttackCanUseOperation(base, operation)) {
        failed = true;
        break;
      }
      const wave = generateDigitAttackWaveFromBase(base, operation, nextOperation);
      if (!wave) {
        failed = true;
        break;
      }
      waves.push(wave);
      base = wave.target;
    }

    if (failed || waves.length !== DIGIT_ATTACK_WAVE_COUNT) continue;
    const numbers = waves.flatMap((wave) => [wave.base, wave.target, wave.operation, ...wave.operands]);
    const puzzle = {
      difficulty: "Standard",
      target: DIGIT_ATTACK_REQUIRED_HITS,
      numbers,
      gameKey: "digit_attack",
      initialGrid: [],
    };
    if (isDigitAttackPuzzleEncodingValid(puzzle)) return puzzle;
  }
  throw new Error("Rakam Saldırısı zincir bulmacası üretilemedi.");
}

function normalizeDigitAttackChoices(answer = {}, maxCount = DIGIT_ATTACK_WAVE_COUNT) {
  if (!Array.isArray(answer.choices)) return null;
  const choices = answer.choices.map(Number);
  if (choices.length < 1) return null;
  if (maxCount !== null && maxCount !== undefined && choices.length > maxCount) return null;
  if (!choices.every((lane) => Number.isInteger(lane) && lane >= 0 && lane <= 2)) return null;
  return choices;
}

function digitAttackEvaluateAnswer(puzzle, answer = {}) {
  if(puzzle?.gameKey === "number_route") return routeEvaluate(puzzle,answer);
  if (!isDigitAttackPuzzleEncodingValid(puzzle)) return null;

  if (isEndlessDigitAttackPuzzle(puzzle)) {
    const choices = normalizeDigitAttackChoices(answer, null);
    if (!choices) return null;
    const seed = Number(puzzle.digitAttackInfiniteSeed);
    let base = Number(puzzle.digitAttackInitialBase);
    let correct = 0;
    let mistakes = 0;
    for (let index = 0; index < choices.length; index += 1) {
      const wave = digitAttackGenerateEndlessWave(seed, index, base);
      if (!wave) return null;
      const correctLane = digitAttackCorrectLane(wave);
      if (correctLane < 0) return null;
      if (choices[index] === correctLane) correct += 1;
      else mistakes += 1;
      base = wave.target;
      if (mistakes >= DIGIT_ATTACK_MAX_MISTAKES) {
        if (index !== choices.length - 1) return null;
        return { terminal: true, won: false, correct, mistakes, reachedWave: choices.length };
      }
    }
    return { terminal: false, won: false, correct, mistakes, reachedWave: choices.length };
  }

  const waves = digitAttackDecodeWaves(puzzle.numbers);
  if (!waves) return null;
  const choices = normalizeDigitAttackChoices(answer, waves.length);
  if (!choices) return null;
  let correct = 0;
  let mistakes = 0;
  for (let index = 0; index < choices.length; index += 1) {
    const correctLane = digitAttackCorrectLane(waves[index]);
    if (choices[index] === correctLane) correct += 1;
    else mistakes += 1;
    const lost = mistakes >= DIGIT_ATTACK_MAX_MISTAKES;
    if (lost) {
      if (index !== choices.length - 1) return null;
      return { terminal: true, won: false, correct, mistakes, reachedWave: choices.length };
    }
  }
  const completedAllWaves = choices.length >= waves.length;
  return {
    terminal: completedAllWaves,
    won: completedAllWaves && mistakes < DIGIT_ATTACK_MAX_MISTAKES,
    correct,
    mistakes,
    reachedWave: choices.length,
  };
}

function validateDigitAttackChallengeAnswer(puzzle, answer = {}) {
  const result = digitAttackEvaluateAnswer(puzzle, answer);
  if (!result || !result.terminal) return false;
  if (Number(answer.correctCount) !== result.correct) return false;
  if (Number(answer.mistakes) !== result.mistakes) return false;
  const expectedOutcome = result.won ? "completed" : "three_mistakes";
  return safeText(answer.outcome, "", 32) === expectedOutcome;
}

function digitAttackAnswerIsWinning(puzzle, answer = {}) {
  const result = digitAttackEvaluateAnswer(puzzle, answer);
  return result?.terminal === true && result.won === true;
}

const SHORTEST_PATH_ROWS = 3;
const SHORTEST_PATH_COLS = 4;
const SHORTEST_PATH_EDGE_COUNT = 17;
const SHORTEST_PATH_END_NODE = 11;

function shortestPathHorizontalEdgeIndex(row, col) { return row * 3 + col; }
function shortestPathVerticalEdgeIndex(row, col) { return 9 + row * 4 + col; }

function shortestPathEdgeWeight(numbers, a, b) {
  const ar = Math.floor(a / 4), ac = a % 4;
  const br = Math.floor(b / 4), bc = b % 4;
  let index = -1;
  if (ar === br && Math.abs(ac - bc) === 1) index = shortestPathHorizontalEdgeIndex(ar, Math.min(ac, bc));
  else if (ac === bc && Math.abs(ar - br) === 1) index = shortestPathVerticalEdgeIndex(Math.min(ar, br), ac);
  if (index < 0 || index >= numbers.length) return null;
  const value = Number(numbers[index]);
  return Number.isInteger(value) ? value : null;
}

function shortestPathRouteIsLegal(route) {
  if (!Array.isArray(route) || route.length !== 6 || route[0] !== 0 || route[5] !== 11) return false;
  for (let i = 0; i < route.length - 1; i += 1) {
    const a = route[i], b = route[i + 1];
    const ar = Math.floor(a / 4), ac = a % 4;
    const br = Math.floor(b / 4), bc = b % 4;
    if (!((br === ar && bc === ac + 1) || (br === ar + 1 && bc === ac))) return false;
  }
  return true;
}

function shortestPathRouteTotal(numbersRaw, routeRaw) {
  const numbers = Array.isArray(numbersRaw) ? numbersRaw.map(Number) : [];
  const route = Array.isArray(routeRaw) ? routeRaw.map(Number) : [];
  if (numbers.length !== 17 || !shortestPathRouteIsLegal(route)) return null;
  let total = 0;
  for (let i = 0; i < route.length - 1; i += 1) {
    const weight = shortestPathEdgeWeight(numbers, route[i], route[i + 1]);
    if (weight === null) return null;
    total += weight;
  }
  return total;
}

function shortestPathAllRoutes() {
  const out = [];
  function walk(node, path) {
    if (node === 11) { out.push(path); return; }
    const row = Math.floor(node / 4), col = node % 4;
    if (col + 1 < 4) walk(node + 1, [...path, node + 1]);
    if (row + 1 < 3) walk(node + 4, [...path, node + 4]);
  }
  walk(0, [0]);
  return out;
}

const SHORTEST_PATH_ROUTES = Object.freeze(shortestPathAllRoutes().map((route) => Object.freeze(route)));

function shortestPathWinningRoutes(numbers) {
  const totals = SHORTEST_PATH_ROUTES.map((route) => ({ route, total: shortestPathRouteTotal(numbers, route) }));
  const minimum = Math.min(...totals.map((item) => item.total ?? Number.MAX_SAFE_INTEGER));
  return { minimum, routes: totals.filter((item) => item.total === minimum).map((item) => item.route) };
}

function isShortestPathPuzzleEncodingValid(puzzle) {
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  if (numbers.length !== 17 || numbers.some((v) => !Number.isInteger(v))) return false;
  if ([...numbers].sort((a,b)=>a-b).some((v,i)=>v !== i + 1)) return false;
  const winning = shortestPathWinningRoutes(numbers);
  return Number(puzzle?.target) === winning.minimum && winning.routes.length === 1;
}

function generateShortestPathPuzzle() {
  const base = Array.from({ length: 17 }, (_, i) => i + 1);
  for (let attempt = 0; attempt < 500; attempt += 1) {
    const numbers = shuffled(base);
    const winning = shortestPathWinningRoutes(numbers);
    if (winning.routes.length !== 1) continue;
    return { difficulty: "Standard", target: winning.minimum, numbers, gameKey: "shortest_path", initialGrid: [] };
  }
  const numbers = [1,17,15,14,13,12,11,10,9,2,8,7,3,6,5,4,16];
  const winning = shortestPathWinningRoutes(numbers);
  if (winning.routes.length !== 1) throw new Error("En Kısa Yol bulmacası üretilemedi.");
  return { difficulty: "Standard", target: winning.minimum, numbers, gameKey: "shortest_path", initialGrid: [] };
}

function normalizeShortestPathRoute(answer = {}) {
  if (!Array.isArray(answer?.route)) return null;
  const route = answer.route.map(Number);
  return shortestPathRouteIsLegal(route) ? route : null;
}

function validateShortestPathChallengeAnswer(puzzle, answer = {}) {
  return isShortestPathPuzzleEncodingValid(puzzle) && normalizeShortestPathRoute(answer) !== null;
}

function shortestPathAnswerIsWinning(puzzle, answer = {}) {
  const route = normalizeShortestPathRoute(answer);
  return route !== null && isShortestPathPuzzleEncodingValid(puzzle) &&
    shortestPathRouteTotal(puzzle.numbers, route) === Number(puzzle.target);
}


function infiniteShortestPathDimensions(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 40) return { rows: 3, cols: 3 };
  if (stage <= 80) return { rows: 3, cols: 4 };
  if (stage <= 120) return { rows: 4, cols: 4 };
  // 121+: her satırda 5 nokta, toplam 4 satır = 20 nokta.
  return { rows: 4, cols: 5 };
}

function shortestPathDynamicEdgeCount(rows, cols) { return rows * (cols - 1) + (rows - 1) * cols; }
function shortestPathDynamicHorizontalIndex(rows, cols, row, col) { return row * (cols - 1) + col; }
function shortestPathDynamicVerticalIndex(rows, cols, row, col) { return rows * (cols - 1) + row * cols + col; }
function shortestPathDynamicEdgeWeight(numbers, rows, cols, a, b) {
  const ar = Math.floor(a / cols), ac = a % cols, br = Math.floor(b / cols), bc = b % cols;
  let index = -1;
  if (ar === br && Math.abs(ac - bc) === 1) index = shortestPathDynamicHorizontalIndex(rows, cols, ar, Math.min(ac, bc));
  else if (ac === bc && Math.abs(ar - br) === 1) index = shortestPathDynamicVerticalIndex(rows, cols, Math.min(ar, br), ac);
  return index >= 0 ? Number(numbers[index]) : null;
}
function shortestPathDynamicRoutes(rows, cols) {
  const end = rows * cols - 1, out = [];
  function walk(node, path) {
    if (node === end) { out.push(path); return; }
    const row = Math.floor(node / cols), col = node % cols;
    if (col + 1 < cols) walk(node + 1, [...path, node + 1]);
    if (row + 1 < rows) walk(node + cols, [...path, node + cols]);
  }
  walk(0, [0]);
  return out;
}
function shortestPathDynamicTotal(numbers, rows, cols, route) {
  const expectedLength = rows + cols - 1;
  if (!Array.isArray(route) || route.length !== expectedLength || route[0] !== 0 || route[route.length - 1] !== rows * cols - 1) return null;
  let total = 0;
  for (let i = 0; i < route.length - 1; i += 1) {
    const a = route[i], b = route[i + 1];
    const ar = Math.floor(a / cols), ac = a % cols, br = Math.floor(b / cols), bc = b % cols;
    if (!((br === ar && bc === ac + 1) || (br === ar + 1 && bc === ac))) return null;
    const weight = shortestPathDynamicEdgeWeight(numbers, rows, cols, a, b);
    if (!Number.isInteger(weight)) return null;
    total += weight;
  }
  return total;
}
function generateInfiniteShortestPathPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const { rows, cols } = infiniteShortestPathDimensions(stage);
  const edgeCount = shortestPathDynamicEdgeCount(rows, cols);
  const routes = shortestPathDynamicRoutes(rows, cols);
  const base = Array.from({ length: edgeCount }, (_, i) => i + 1);
  for (let attempt = 0; attempt < 1500; attempt += 1) {
    const numbers = shuffled(base);
    const totals = routes.map((route) => ({ route, total: shortestPathDynamicTotal(numbers, rows, cols, route) }));
    const minimum = Math.min(...totals.map((item) => item.total));
    if (totals.filter((item) => item.total === minimum).length !== 1) continue;
    return { difficulty: "Standard", target: minimum, numbers, gameKey: "shortest_path", initialGrid: [], infiniteStage: stage };
  }
  throw new Error("Sonsuz En Kısa Yol bulmacası üretilemedi.");
}
function validateInfiniteShortestPathAnswer(puzzle, answer = {}) {
  const { rows, cols } = infiniteShortestPathDimensions(puzzle?.infiniteStage);
  const edgeCount = shortestPathDynamicEdgeCount(rows, cols);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  if (numbers.length !== edgeCount || [...numbers].sort((a,b)=>a-b).some((v,i)=>v !== i+1)) return false;
  const route = Array.isArray(answer?.route) ? answer.route.map(Number) : [];
  return shortestPathDynamicTotal(numbers, rows, cols, route) !== null;
}
function infiniteShortestPathAnswerIsWinning(puzzle, answer = {}) {
  const { rows, cols } = infiniteShortestPathDimensions(puzzle?.infiniteStage);
  const route = Array.isArray(answer?.route) ? answer.route.map(Number) : [];
  return shortestPathDynamicTotal(puzzle?.numbers, rows, cols, route) === Number(puzzle?.target);
}

// ============================================================================
// 729 / SAYI BULMACASI

// ============================================================================
// 729 / SAYI BULMACASI / SUDOKU / NONOGRAM / SONUCU BUL authoritative rules
// ============================================================================
const MERGE_5120_ROWS = 8;
const MERGE_5120_COLS = 6;
const MERGE_5120_CELLS = MERGE_5120_ROWS * MERGE_5120_COLS;
// Sonsuz 729'da toplam hamle sayısına yapay bir üst sınır yoktur.
// Uzun koşular secure_game_challenges.progress_state içinde kompakt authoritative checkpoint olarak tutulur.
const NUMBER_PUZZLE_COLS = 17;
const NUMBER_PUZZLE_ROWS = 17;
const NUMBER_PUZZLE_CELLS = NUMBER_PUZZLE_COLS * NUMBER_PUZZLE_ROWS;
const NUMBER_PUZZLE_EMPTY = -9000;
const NUMBER_PUZZLE_PLUS = -9001;
const NUMBER_PUZZLE_MINUS = -9002;
const NUMBER_PUZZLE_MULTIPLY = -9003;
const NUMBER_PUZZLE_DIVIDE = -9004;
const NUMBER_PUZZLE_EQUALS = -9005;

function merge5120Hash(seedValue, orderValue) {
  let x = (Number(seedValue) | 0) ^ Math.imul(Number(orderValue) | 0, 0x9E3779B9 | 0);
  x ^= x >>> 16;
  x = Math.imul(x, 0x7FEB352D | 0);
  x ^= x >>> 15;
  x = Math.imul(x, 0x846CA68B | 0);
  x ^= x >>> 16;
  return (x >>> 0) / 4294967296;
}

const MERGE_729_CHECKPOINT_ENCODING = "power_exponent_v1";

function merge729LegacyPowerToExponent(valueRaw) {
  const value = Number(valueRaw);
  if (!Number.isInteger(value)) return null;
  // v16 client 3^20'yi Int'e sığdıramadığı için 2 milyara clamp ediyordu.
  if (value === 2_000_000_000) return 20;
  if (value < 3) return null;
  let current = 3;
  let exponent = 1;
  while (current < value && current <= Math.floor(Number.MAX_SAFE_INTEGER / 3)) {
    current *= 3;
    exponent += 1;
  }
  return current === value ? exponent : null;
}

function merge729RawValueCapped(exponentValue, cap = 2_000_000_000) {
  const exponent = Math.max(0, Math.floor(Number(exponentValue) || 0));
  let value = 1;
  for (let i = 0; i < exponent; i += 1) {
    if (value > Math.floor(cap / 3)) return cap;
    value *= 3;
  }
  return Math.min(cap, value);
}

function merge5120AllowedValues(minExponent, maxExponent) {
  const min = Math.max(1, Math.floor(Number(minExponent) || 1));
  const max = Math.max(min, Math.floor(Number(maxExponent) || min));
  const result = [];
  for (let exponent = min; exponent <= max; exponent += 1) result.push(exponent);
  return result;
}

// v17+: 729 tahtasında ham sayı değil 3'ün üssü tutulur.
// 1=3, 2=9, 6=729, 19=3^19, 20=3^20 ...
function merge5120HighestTile(board) {
  const values = board.filter((v) => v != null).map(Number);
  return values.length ? Math.max(...values) : 1;
}

function merge5120SpawnBounds(board) {
  const highestExponent = merge5120HighestTile(board);
  if (highestExponent <= 5) return [1, 3];
  if (highestExponent < 7) return [1, 4];
  return [Math.max(1, highestExponent - 6), Math.max(1, highestExponent - 2)];
}

function merge5120TopValues(board) {
  const result = [];
  for (let col = 0; col < MERGE_5120_COLS; col += 1) {
    for (let row = 0; row < MERGE_5120_ROWS; row += 1) {
      const value = board[row * MERGE_5120_COLS + col];
      if (value != null) { result.push(Number(value)); break; }
    }
  }
  return result;
}

function merge5120Tile(seed, orderValue, board) {
  const order = Math.max(1, Math.floor(Number(orderValue) || 1));
  if (order <= 10) return merge5120Hash(seed, order) < 0.60 ? 1 : 2; // 3 veya 9
  const [minExponent, maxExponent] = merge5120SpawnBounds(board);
  const allowed = merge5120AllowedValues(minExponent, maxExponent);
  const topValues = merge5120TopValues(board);
  const topAllowed = topValues.filter((v) => allowed.includes(v));
  const chooseSame = merge5120Hash((Number(seed) | 0) ^ (0x13579BDF | 0), order) < 0.80;
  const pick = (values, salt) => values[Math.min(values.length - 1, Math.floor(merge5120Hash((Number(seed) | 0) ^ (salt | 0), order) * values.length))];
  if (chooseSame && topAllowed.length) return pick(topAllowed, 0x02468ACE);
  const topSet = new Set(topValues);
  const different = allowed.filter((v) => !topSet.has(v));
  if (different.length) return pick(different, 0x5A17C9E3);
  if (topAllowed.length) return pick(topAllowed, 0x31415926);
  return pick(allowed, 0x27182818);
}

function merge5120ConnectedSame(board, startIndex, value) {
  if (startIndex < 0 || startIndex >= board.length || Number(board[startIndex]) !== Number(value)) return [];
  const queue = [startIndex];
  const seen = new Set([startIndex]);
  while (queue.length) {
    const index = queue.shift();
    const row = Math.floor(index / MERGE_5120_COLS), col = index % MERGE_5120_COLS;
    const neighbors = [
      row < MERGE_5120_ROWS - 1 ? index + MERGE_5120_COLS : -1,
      col > 0 ? index - 1 : -1,
      col < MERGE_5120_COLS - 1 ? index + 1 : -1,
      row > 0 ? index - MERGE_5120_COLS : -1,
    ];
    for (const next of neighbors) {
      if (next >= 0 && !seen.has(next) && Number(board[next]) === Number(value)) {
        seen.add(next); queue.push(next);
      }
    }
  }
  return Array.from(seen);
}

function merge5120Gravity(board) {
  for (let col = 0; col < MERGE_5120_COLS; col += 1) {
    const values = [];
    for (let row = MERGE_5120_ROWS - 1; row >= 0; row -= 1) {
      const value = board[row * MERGE_5120_COLS + col];
      if (value != null) values.push(value);
      board[row * MERGE_5120_COLS + col] = null;
    }
    values.forEach((value, index) => {
      board[(MERGE_5120_ROWS - 1 - index) * MERGE_5120_COLS + col] = value;
    });
  }
}

function merge5120BelowFloorIndices(board) {
  const [minExponent] = merge5120SpawnBounds(board);
  if (minExponent <= 1) return [];
  const result = [];
  board.forEach((value, index) => {
    if (value != null && Number(value) < minExponent) result.push(index);
  });
  return result;
}

function merge5120ExplodeBelowFloor(board, indices, trackedRow, trackedCol) {
  if (!Array.isArray(indices) || indices.length === 0) return trackedRow;
  for (const index of indices) {
    if (index >= 0 && index < board.length) board[index] = null;
  }
  let occupiedBelow = 0;
  for (let row = trackedRow + 1; row < MERGE_5120_ROWS; row += 1) {
    if (board[row * MERGE_5120_COLS + trackedCol] != null) occupiedBelow += 1;
  }
  merge5120Gravity(board);
  return Math.max(0, Math.min(MERGE_5120_ROWS - 1, MERGE_5120_ROWS - 1 - occupiedBelow));
}

function merge5120DropState(state, seed, columnValue) {
  const column = Math.floor(Number(columnValue));
  if (!Number.isInteger(column) || column < 0 || column >= MERGE_5120_COLS) return null;
  const board = state.board.slice();
  let currentRow = -1;
  for (let r = MERGE_5120_ROWS - 1; r >= 0; r -= 1) {
    if (board[r * MERGE_5120_COLS + column] == null) { currentRow = r; break; }
  }
  if (currentRow < 0) return null;

  const currentCol = column;
  let currentValue = merge5120Tile(seed, Number(state.moveCount || 0) + 1, board);
  board[currentRow * MERGE_5120_COLS + currentCol] = currentValue;

  const initialExplosions = merge5120BelowFloorIndices(board);
  if (initialExplosions.length) {
    currentRow = merge5120ExplodeBelowFloor(board, initialExplosions, currentRow, currentCol);
  }

  let score = Math.max(0, Number(state.score || 0));
  let maxTileEver = Math.max(0, Number(state.maxTileEver || 0), currentValue);

  while (true) {
    const currentIndex = currentRow * MERGE_5120_COLS + currentCol;
    const connected = merge5120ConnectedSame(board, currentIndex, currentValue);
    if (connected.length < 3) break;
    connected.slice(0, 3).forEach((index) => { board[index] = null; });
    merge5120Gravity(board);
    currentValue += 1;
    maxTileEver = Math.max(maxTileEver, currentValue);
    score = Math.min(MAX_SAFE_SCORE, score + merge729RawValueCapped(currentValue));

    currentRow = -1;
    for (let r = MERGE_5120_ROWS - 1; r >= 0; r -= 1) {
      if (board[r * MERGE_5120_COLS + currentCol] == null) { currentRow = r; break; }
    }
    if (currentRow < 0) break;
    board[currentRow * MERGE_5120_COLS + currentCol] = currentValue;

    const exploding = merge5120BelowFloorIndices(board);
    if (exploding.length) {
      currentRow = merge5120ExplodeBelowFloor(board, exploding, currentRow, currentCol);
    }
  }

  merge5120Gravity(board);
  return { board, moveCount: Number(state.moveCount || 0) + 1, score, maxTileEver };
}

function replayMerge5120(puzzle, answer = {}) {
  const seed = Number(puzzle?.numbers?.[0]);
  const moves = Array.isArray(answer?.moves) ? answer.moves : [];
  if (!Number.isInteger(seed)) return null;
  let state = { board: Array(MERGE_5120_CELLS).fill(null), moveCount: 0, score: 0, maxTileEver: 0 };
  for (const move of moves) {
    if (!Number.isInteger(Number(move))) return null;
    const next = merge5120DropState(state, seed, Number(move));
    if (!next) return null;
    state = next;
  }
  return state;
}

function normalizeMerge5120Checkpoint(raw) {
  const rawBoard = Array.isArray(raw?.board) ? raw.board : null;
  const moveCount = Number(raw?.moveCount ?? 0);
  if (!rawBoard || rawBoard.length !== MERGE_5120_CELLS || !Number.isSafeInteger(moveCount) || moveCount < 0) {
    return { board: Array(MERGE_5120_CELLS).fill(null), moveCount: 0, score: 0, maxTileEver: 0 };
  }

  const exponentEncoding = raw?.tileEncoding === MERGE_729_CHECKPOINT_ENCODING;
  let board;
  let maxTileEver;
  if (exponentEncoding) {
    board = rawBoard.map((value) => value == null ? null : Number(value));
    maxTileEver = Number(raw?.maxTileExponent ?? raw?.maxTileEver ?? 0);
    const valid = board.every((value) => value == null || (Number.isInteger(value) && value > 0));
    if (!valid || !Number.isInteger(maxTileEver) || maxTileEver < 0) {
      return { board: Array(MERGE_5120_CELLS).fill(null), moveCount: 0, score: 0, maxTileEver: 0 };
    }
  } else {
    // v16 ve öncesi DB checkpoint'leri gerçek 3^n değerleri taşır. İlk sync'te exponent'e migrate edilir.
    board = [];
    for (const value of rawBoard) {
      if (value == null) { board.push(null); continue; }
      const exponent = merge729LegacyPowerToExponent(value);
      if (exponent == null) return { board: Array(MERGE_5120_CELLS).fill(null), moveCount: 0, score: 0, maxTileEver: 0 };
      board.push(exponent);
    }
    const oldMax = Number(raw?.maxTileEver ?? 0);
    maxTileEver = oldMax === 0 ? 0 : merge729LegacyPowerToExponent(oldMax);
    if (maxTileEver == null) maxTileEver = board.filter((v) => v != null).reduce((m, v) => Math.max(m, v), 0);
  }

  // Sütunlarda boşluğun altında taş bulunamaz.
  for (let col = 0; col < MERGE_5120_COLS; col += 1) {
    let emptySeen = false;
    for (let row = MERGE_5120_ROWS - 1; row >= 0; row -= 1) {
      const value = board[row * MERGE_5120_COLS + col];
      if (value == null) emptySeen = true;
      else if (emptySeen) return { board: Array(MERGE_5120_CELLS).fill(null), moveCount: 0, score: 0, maxTileEver: 0 };
    }
  }
  maxTileEver = Math.max(maxTileEver, ...board.filter((v) => v != null), 0);
  const checkpointScore = safeScoreNumber(raw?.score, 0);
  return { board, moveCount, score: checkpointScore, maxTileEver };
}

function merge5120InfiniteCheckpointPayload(state) {
  const maxTileExponent = Math.max(0, Number(state?.maxTileEver || 0));
  return {
    tileEncoding: MERGE_729_CHECKPOINT_ENCODING,
    board: Array.isArray(state?.board) ? state.board.slice() : Array(MERGE_5120_CELLS).fill(null),
    moveCount: Math.max(0, Number(state?.moveCount || 0)),
    // Rekabetçi/100 kişilik checkpoint'te puan da kaldığı yeri doğrulamak için korunur.
    // Sonsuz 729 ekonomisinde bu alan leaderboard skoru olarak kullanılmaz.
    score: safeScoreNumber(state?.score, 0),
    // Alan adı geriye dönük istemci koduyla uyumlu tutulur; değeri artık exponent'tir.
    maxTileEver: maxTileExponent,
    maxTileExponent,
  };
}

function merge5120ApplyCheckpointMoves(puzzle, checkpointRaw, baseMoveCountValue, movesRaw) {
  const seed = Number(puzzle?.numbers?.[0]);
  if (!Number.isInteger(seed)) return null;
  const moves = Array.isArray(movesRaw) ? movesRaw.map(Number) : [];
  if (moves.some((move) => !Number.isInteger(move) || move < 0 || move >= MERGE_5120_COLS)) return null;
  const baseMoveCount = Number(baseMoveCountValue ?? 0);
  if (!Number.isSafeInteger(baseMoveCount) || baseMoveCount < 0) return null;

  let state = normalizeMerge5120Checkpoint(checkpointRaw);
  if (baseMoveCount > state.moveCount) return null;
  const alreadyApplied = Math.max(0, state.moveCount - baseMoveCount);
  if (alreadyApplied >= moves.length) return state;

  for (let index = alreadyApplied; index < moves.length; index += 1) {
    const next = merge5120DropState(state, seed, moves[index]);
    if (!next) return null;
    state = next;
  }
  return state;
}

function merge5120AnswerMatchesState(state, answer = {}) {
  if (!state) return false;
  const board = Array.isArray(answer?.board) ? answer.board : [];
  if (board.length !== MERGE_5120_CELLS) return false;
  if (!board.every((value, index) => {
    const expected = state.board[index];
    return expected == null ? value == null : Number(value) === expected;
  })) return false;
  const totalMoveCount = Number(answer?.totalMoveCount ?? state.moveCount);
  return Number.isSafeInteger(totalMoveCount) && totalMoveCount === Number(state.moveCount || 0);
}

function validateMerge5120Answer(puzzle, answer = {}) {
  const state = replayMerge5120(puzzle, answer);
  if (!state) return false;
  if (!Number.isInteger(Number(answer?.score)) || Number(answer.score) !== state.score) return false;
  const board = Array.isArray(answer?.board) ? answer.board : [];
  if (board.length !== MERGE_5120_CELLS) return false;
  return board.every((value, index) => {
    const expected = state.board[index];
    return expected == null ? value == null : Number(value) === expected;
  });
}

function merge5120OverflowColumnIsValid(state, columnValue) {
  const column = Number(columnValue);
  if (!state || !Array.isArray(state.board)) return false;
  if (!Number.isInteger(column) || column < 0 || column >= MERGE_5120_COLS) return false;
  return state.board[column] != null;
}

function merge5120AnswerIsWinning(puzzle, answer = {}) {
  if (!validateMerge5120Answer(puzzle, answer)) return false;
  return Number(answer.score) >= Math.max(100, Number(puzzle?.target || 100));
}

function merge5120StateReached729(state) {
  return !!state && Number(state.maxTileEver || 0) >= 6; // 3^6 = 729
}

function merge5120StateIsWinning(puzzle, state) {
  return !!state && Number(state.score || 0) >= Math.max(100, Number(puzzle?.target || 100));
}

function merge5120AnswerReached729(puzzle, answer = {}) {
  return merge5120StateReached729(replayMerge5120(puzzle, answer));
}

function generateMerge5120Puzzle() {
  return {
    difficulty: "Standard",
    target: 100,
    numbers: [secureRandomInt(1, 0x7fffffff)],
    gameKey: "merge_5120",
    initialGrid: [],
  };
}

function numberPuzzlePath(equationIndex) {
  // 8 işlemin tamamı tek bir bağlı ağın parçasıdır: hiçbir işlem bağımsız değildir.
  // Aynı yöndeki iki işlem bitişik satır/sütunda bulunmaz; aralarında en az bir boş
  // satır veya sütun vardır. Tüm ağ 9 sütun x 13 satır sınırının içinde kalır.
  // Token sırası her zaman başlangıç -> işlem -> sayı -> '=' -> sonuç olduğundan
  // yatay sonuç sağda, dikey sonuç alttadır.
  //
  // Üretim sırası özellikle topolojik seçildi: ilk işlem dışındaki her yolun ilk
  // hücresi daha önce üretilmiş başka bir işlemin sayı hücresiyle kesişir. Böylece
  // mevcut startValue mekanizması kesişimde aynı sayıyı garanti eder.
  const coords = [
    // H0: kök
    [[0,0],[0,1],[0,2],[0,3],[0,4]],
    // V0: H0'ın başlangıcıyla kesişir
    [[0,0],[1,0],[2,0],[3,0],[4,0]],
    // H1: V0'ın orta sayı hücresiyle kesişir
    [[2,0],[2,1],[2,2],[2,3],[2,4]],
    // H2: V0'ın sonuç hücresiyle kesişir
    [[4,0],[4,1],[4,2],[4,3],[4,4]],
    // V1: H2'nin orta sayı hücresiyle kesişir
    [[4,2],[5,2],[6,2],[7,2],[8,2]],
    // H3: V1'in orta sayı hücresiyle kesişir
    [[6,2],[6,3],[6,4],[6,5],[6,6]],
    // V2 ve V3: H3'ün sayı hücrelerinden dallanır; birbirlerine bitişik değildir.
    [[6,4],[7,4],[8,4],[9,4],[10,4]],
    [[6,6],[7,6],[8,6],[9,6],[10,6]],
  ];
  const path = coords[equationIndex];
  if (!path) throw new Error("Sayı bulmacası yol indeksi geçersiz.");
  return path.map(([row, col]) => row * NUMBER_PUZZLE_COLS + col);
}

function applySimpleMath(a, op, b) {
  if (op === NUMBER_PUZZLE_PLUS) return a + b;
  if (op === NUMBER_PUZZLE_MINUS) return a - b;
  if (op === NUMBER_PUZZLE_MULTIPLY) return a * b;
  if (op === NUMBER_PUZZLE_DIVIDE) return b !== 0 && a % b === 0 ? a / b : null;
  return null;
}

function generateNumberPuzzleEquation(start, doubleOperation) {
  const operators = [NUMBER_PUZZLE_PLUS, NUMBER_PUZZLE_MINUS, NUMBER_PUZZLE_MULTIPLY, NUMBER_PUZZLE_DIVIDE];
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const op1 = operators[secureRandomInt(0, operators.length)];
    const b = secureRandomInt(1, op1 === NUMBER_PUZZLE_MULTIPLY ? 10 : 30);
    if (!doubleOperation) {
      const result = applySimpleMath(start, op1, b);
      if (Number.isInteger(result) && result >= 1 && result < 50) {
        // Tek işlemli denklem de artık aralıksızdır: sayı işlem sayı = sonuç.
        return [start, op1, b, NUMBER_PUZZLE_EQUALS, result];
      }
      continue;
    }
    const op2 = operators[secureRandomInt(0, operators.length)];
    const c = secureRandomInt(1, op2 === NUMBER_PUZZLE_MULTIPLY ? 8 : 20);
    // Standart işlem önceliği.
    let result;
    if (op2 === NUMBER_PUZZLE_MULTIPLY || op2 === NUMBER_PUZZLE_DIVIDE) {
      const right = applySimpleMath(b, op2, c);
      result = right == null ? null : applySimpleMath(start, op1, right);
    } else {
      const left = (op1 === NUMBER_PUZZLE_MULTIPLY || op1 === NUMBER_PUZZLE_DIVIDE)
        ? applySimpleMath(start, op1, b)
        : null;
      result = left == null ? applySimpleMath(applySimpleMath(start, op1, b), op2, c) : applySimpleMath(left, op2, c);
    }
    if (Number.isInteger(result) && result >= 1 && result < 50) {
      return [start, op1, b, op2, c, NUMBER_PUZZLE_EQUALS, result];
    }
  }
  if (doubleOperation) {
    return [start, NUMBER_PUZZLE_PLUS, 1, NUMBER_PUZZLE_PLUS, 1, NUMBER_PUZZLE_EQUALS, Math.min(49, start + 2)];
  }
  return [start, NUMBER_PUZZLE_PLUS, 1, NUMBER_PUZZLE_EQUALS, Math.min(49, start + 1)];
}

function generateNumberPuzzle() {
  const equationCount = 8;
  // 8 tek-işlemli denklem tek bir kesişen ağ oluşturur. Tümü 9×13 görünür alan içindedir;
  // aynı yöndeki işlemler arasında en az bir boş satır/sütun bulunur.
  const solution = Array(NUMBER_PUZZLE_CELLS).fill(NUMBER_PUZZLE_EMPTY);
  let numberOccurrences = 0;
  const numberCellSet = new Set();

  for (let eq = 0; eq < equationCount; eq += 1) {
    const path = numberPuzzlePath(eq);
    const existingStart = solution[path[0]];
    const startValue = existingStart > 0 ? existingStart : secureRandomInt(2, 30);
    const tokens = generateNumberPuzzleEquation(startValue, false);
    if (tokens.length !== path.length) throw new Error("Sayı bulmacası yol/denklem uzunluğu uyuşmuyor.");
    tokens.forEach((token, tokenIndex) => {
      const cell = path[tokenIndex];
      if (solution[cell] !== NUMBER_PUZZLE_EMPTY && solution[cell] !== token) {
        throw new Error("Sayı bulmacası kesişim üretimi tutarsız.");
      }
      solution[cell] = token;
      if (token > 0) {
        numberOccurrences += 1;
        numberCellSet.add(cell);
      }
    });
  }

  if (numberOccurrences !== 24) {
    throw new Error(`Sayı bulmacası sayı adedi beklenenden farklı: ${numberOccurrences}`);
  }

  const initialGrid = solution.map((value) => value);
  const numberCells = shuffled([...numberCellSet]);
  const hiddenCount = Math.min(12, numberCells.length);
  numberCells.slice(0, hiddenCount).forEach((index) => { initialGrid[index] = null; });
  return { difficulty: "Standard", target: equationCount, numbers: solution, gameKey: "number_puzzle", initialGrid };
}


function generateInfiniteNumberPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const fixedCount = stage <= 40 ? 8 : stage <= 80 ? 6 : stage <= 120 ? 4 : 2;
  const puzzle = generateNumberPuzzle();
  const numberCells = puzzle.numbers.map((value, index) => value > 0 ? index : -1).filter((index) => index >= 0);
  const fixed = new Set(shuffled(numberCells).slice(0, Math.min(fixedCount, numberCells.length)));
  const initialGrid = puzzle.numbers.map((value, index) => value > 0 ? (fixed.has(index) ? value : null) : value);
  return { ...puzzle, initialGrid, infiniteStage: stage };
}

function validateNumberPuzzleAnswer(puzzle, answer = {}) {
  const solution = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const grid = Array.isArray(answer?.grid) ? answer.grid.map((value) => value == null ? null : Number(value)) : [];
  if (solution.length !== NUMBER_PUZZLE_CELLS || grid.length !== NUMBER_PUZZLE_CELLS) return false;

  // İşlem, eşittir ve boş hücrelerin yapısı değişemez; başlangıçta sabit bırakılan sayılar da sabittir.
  for (let index = 0; index < solution.length; index += 1) {
    const expected = solution[index];
    if (expected <= NUMBER_PUZZLE_EMPTY && Number(grid[index]) !== expected) return false;
    const fixed = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid[index] : null;
    if (fixed != null && Number(fixed) > 0 && Number(grid[index]) !== Number(fixed)) return false;
  }

  // Oyuncu yalnız verilen sayı taşlarını yeniden düzenleyebilir; yeni sayı üretemez.
  const expectedNumbers = solution.filter((value) => value > 0).sort((a, b) => a - b);
  const submittedNumbers = grid.filter((value, index) => solution[index] > 0 && Number.isInteger(value) && value > 0)
    .sort((a, b) => a - b);
  if (expectedNumbers.length !== submittedNumbers.length) return false;
  if (expectedNumbers.some((value, index) => value !== submittedNumbers[index])) return false;

  // Tek bir üretilmiş dizilimi değil, kesişen bütün denklemleri aynı anda doğru yapan eşdeğer
  // dizilimleri kabul et. Örn. 44-3=41 yerine 44-41=3 diğer kesişimleri bozmuyorsa geçerlidir.
  const equationCount = Math.max(1, Math.min(8, Number(puzzle?.target || 8)));
  for (let eq = 0; eq < equationCount; eq += 1) {
    const path = numberPuzzlePath(eq);
    if (!Array.isArray(path) || path.length !== 5) return false;
    const a = Number(grid[path[0]]);
    const operator = Number(grid[path[1]]);
    const b = Number(grid[path[2]]);
    const equals = Number(grid[path[3]]);
    const result = Number(grid[path[4]]);
    if (![a, operator, b, equals, result].every(Number.isInteger) || a <= 0 || b <= 0 || result <= 0) return false;
    if (equals !== NUMBER_PUZZLE_EQUALS) return false;
    const calculated = applySimpleMath(a, operator, b);
    if (!Number.isInteger(calculated) || calculated !== result) return false;
  }
  return true;
}

const SUDOKU_SIZE = 6;
const SUDOKU_CELLS = SUDOKU_SIZE * SUDOKU_SIZE;
const SUDOKU_BOX_ROWS = 2;
const SUDOKU_BOX_COLS = 3;
const SUDOKU_BOXES_PER_ROW = SUDOKU_SIZE / SUDOKU_BOX_COLS;
const SUDOKU_GIVEN_COUNT = 14;

function sudokuBoxIndex(row, col) {
  return Math.floor(row / SUDOKU_BOX_ROWS) * SUDOKU_BOXES_PER_ROW + Math.floor(col / SUDOKU_BOX_COLS);
}

function sudokuSolutionCount(gridInput, limit = 2) {
  if (!Array.isArray(gridInput) || gridInput.length !== SUDOKU_CELLS) return 0;
  const grid = gridInput.map((value) => Number(value) || 0);
  const rowMask = Array(SUDOKU_SIZE).fill(0);
  const colMask = Array(SUDOKU_SIZE).fill(0);
  const boxMask = Array(SUDOKU_SIZE).fill(0);
  for (let index = 0; index < SUDOKU_CELLS; index += 1) {
    const value = grid[index];
    if (value === 0) continue;
    if (value < 1 || value > SUDOKU_SIZE) return 0;
    const row = Math.floor(index / SUDOKU_SIZE);
    const col = index % SUDOKU_SIZE;
    const box = sudokuBoxIndex(row, col);
    const bit = 1 << value;
    if ((rowMask[row] & bit) || (colMask[col] & bit) || (boxMask[box] & bit)) return 0;
    rowMask[row] |= bit; colMask[col] |= bit; boxMask[box] |= bit;
  }

  let count = 0;
  function search() {
    if (count >= limit) return;
    let bestIndex = -1;
    let bestCandidates = 0;
    let bestCount = SUDOKU_SIZE + 1;
    for (let index = 0; index < SUDOKU_CELLS; index += 1) {
      if (grid[index] !== 0) continue;
      const row = Math.floor(index / SUDOKU_SIZE);
      const col = index % SUDOKU_SIZE;
      const box = sudokuBoxIndex(row, col);
      const used = rowMask[row] | colMask[col] | boxMask[box];
      let candidates = 0;
      let candidateCount = 0;
      for (let value = 1; value <= SUDOKU_SIZE; value += 1) {
        const bit = 1 << value;
        if ((used & bit) === 0) { candidates |= bit; candidateCount += 1; }
      }
      if (candidateCount === 0) return;
      if (candidateCount < bestCount) {
        bestCount = candidateCount;
        bestIndex = index;
        bestCandidates = candidates;
        if (candidateCount === 1) break;
      }
    }
    if (bestIndex < 0) { count += 1; return; }

    const row = Math.floor(bestIndex / SUDOKU_SIZE);
    const col = bestIndex % SUDOKU_SIZE;
    const box = sudokuBoxIndex(row, col);
    for (let value = 1; value <= SUDOKU_SIZE && count < limit; value += 1) {
      const bit = 1 << value;
      if ((bestCandidates & bit) === 0) continue;
      grid[bestIndex] = value;
      rowMask[row] |= bit; colMask[col] |= bit; boxMask[box] |= bit;
      search();
      rowMask[row] &= ~bit; colMask[col] &= ~bit; boxMask[box] &= ~bit;
      grid[bestIndex] = 0;
    }
  }
  search();
  return count;
}

function sudokuSolutionIsValid(solution) {
  if (!Array.isArray(solution) || solution.length !== SUDOKU_CELLS) return false;
  const expected = new Set(Array.from({ length: SUDOKU_SIZE }, (_, i) => i + 1));
  const complete = (values) => values.length === SUDOKU_SIZE && values.every((v) => expected.has(v)) && new Set(values).size === SUDOKU_SIZE;
  for (let row = 0; row < SUDOKU_SIZE; row += 1) {
    if (!complete(Array.from({ length: SUDOKU_SIZE }, (_, col) => Number(solution[row * SUDOKU_SIZE + col])))) return false;
  }
  for (let col = 0; col < SUDOKU_SIZE; col += 1) {
    if (!complete(Array.from({ length: SUDOKU_SIZE }, (_, row) => Number(solution[row * SUDOKU_SIZE + col])))) return false;
  }
  for (let boxRow = 0; boxRow < SUDOKU_SIZE; boxRow += SUDOKU_BOX_ROWS) {
    for (let boxCol = 0; boxCol < SUDOKU_SIZE; boxCol += SUDOKU_BOX_COLS) {
      const values = [];
      for (let r = 0; r < SUDOKU_BOX_ROWS; r += 1) {
        for (let c = 0; c < SUDOKU_BOX_COLS; c += 1) {
          values.push(Number(solution[(boxRow + r) * SUDOKU_SIZE + boxCol + c]));
        }
      }
      if (!complete(values)) return false;
    }
  }
  return true;
}

function sudokuPuzzleEncodingValid(puzzle) {
  const solution = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  if (Number(puzzle?.target) !== SUDOKU_CELLS || !sudokuSolutionIsValid(solution)) return false;
  if (initialGrid.length !== SUDOKU_CELLS || initialGrid.filter((v) => v !== null && v !== undefined).length !== SUDOKU_GIVEN_COUNT) return false;
  for (let index = 0; index < SUDOKU_CELLS; index += 1) {
    const fixed = initialGrid[index];
    if (fixed !== null && fixed !== undefined && Number(fixed) !== solution[index]) return false;
  }
  const givens = initialGrid.map((v) => v == null ? 0 : Number(v));
  return sudokuSolutionCount(givens, 2) === 1;
}

function generateSudokuPuzzle() {
  for (let generationAttempt = 0; generationAttempt < 20; generationAttempt += 1) {
    const shuffledGroups = (groupSize, groupCount) => shuffled(Array.from({ length: groupCount }, (_, i) => i)).flatMap((group) =>
      shuffled(Array.from({ length: groupSize }, (_, i) => i)).map((inner) => group * groupSize + inner)
    );
    const rows = shuffledGroups(SUDOKU_BOX_ROWS, SUDOKU_SIZE / SUDOKU_BOX_ROWS);
    const cols = shuffledGroups(SUDOKU_BOX_COLS, SUDOKU_SIZE / SUDOKU_BOX_COLS);
    const digits = shuffled(Array.from({ length: SUDOKU_SIZE }, (_, i) => i + 1));
    const pattern = (r, c) => (r * SUDOKU_BOX_COLS + Math.floor(r / SUDOKU_BOX_ROWS) + c) % SUDOKU_SIZE;
    const solution = rows.flatMap((row) => cols.map((col) => digits[pattern(row, col)]));
    const working = solution.slice();
    let clueCount = SUDOKU_CELLS;

    // Tam 14 başlangıç hücresine inerken tek çözümü koru.
    for (const index of shuffled(Array.from({ length: SUDOKU_CELLS }, (_, cell) => cell))) {
      if (clueCount <= SUDOKU_GIVEN_COUNT) break;
      const previous = working[index];
      working[index] = 0;
      if (sudokuSolutionCount(working, 2) === 1) {
        clueCount -= 1;
      } else {
        working[index] = previous;
      }
    }

    if (clueCount === SUDOKU_GIVEN_COUNT) {
      const initialGrid = working.map((value) => value === 0 ? null : value);
      const puzzle = { difficulty: "Standard", target: SUDOKU_CELLS, numbers: solution, gameKey: "sudoku", initialGrid };
      if (sudokuPuzzleEncodingValid(puzzle)) return puzzle;
    }
  }
  throw new Error("14 ipuçlu tek çözümlü 6x6 Sudoku üretilemedi.");
}

function validateSudokuAnswer(puzzle, answer = {}) {
  if (!sudokuPuzzleEncodingValid(puzzle)) return false;
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  if (grid.length !== SUDOKU_CELLS || !sudokuSolutionIsValid(grid)) return false;
  for (let index = 0; index < SUDOKU_CELLS; index += 1) {
    const fixed = puzzle.initialGrid[index];
    if (fixed !== null && fixed !== undefined && grid[index] !== Number(fixed)) return false;
  }
  // Üretilen puzzle tek çözümlüdür; yine de authoritative çözümle birebir eşleşmeyi koruyoruz.
  return puzzle.numbers.every((value, index) => grid[index] === Number(value));
}


function sudoku9Pattern(row, col) { return (row * 3 + Math.floor(row / 3) + col) % 9; }
function generateSudoku9Solution() {
  const groups = (groupSize, groupCount) => shuffled(Array.from({ length: groupCount }, (_, i) => i)).flatMap((group) =>
    shuffled(Array.from({ length: groupSize }, (_, i) => i)).map((inner) => group * groupSize + inner));
  const rows = groups(3, 3), cols = groups(3, 3), digits = shuffled(Array.from({ length: 9 }, (_, i) => i + 1));
  return rows.flatMap((r) => cols.map((c) => digits[sudoku9Pattern(r, c)]));
}
function sudoku9SolutionIsValid(solution) {
  if (!Array.isArray(solution) || solution.length !== 81) return false;
  const validSet = (arr) => arr.length === 9 && arr.every((v) => Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= 9) && new Set(arr.map(Number)).size === 9;
  for (let r = 0; r < 9; r += 1) if (!validSet(solution.slice(r * 9, r * 9 + 9))) return false;
  for (let c = 0; c < 9; c += 1) if (!validSet(Array.from({ length: 9 }, (_, r) => solution[r * 9 + c]))) return false;
  for (let br = 0; br < 3; br += 1) for (let bc = 0; bc < 3; bc += 1) {
    const vals = [];
    for (let r = 0; r < 3; r += 1) for (let c = 0; c < 3; c += 1) vals.push(solution[(br * 3 + r) * 9 + bc * 3 + c]);
    if (!validSet(vals)) return false;
  }
  return true;
}
function sudoku9ClueSpec(stageValue) {
  const stage = Math.max(41, Math.floor(Number(stageValue || 41)));
  if (stage <= 80) return { clues: 35, maxPerLine: 4 };
  if (stage <= 120) return { clues: 26, maxPerLine: 3 };
  return { clues: 18, maxPerLine: 2 };
}
function sudoku9CluePositions(clues, maxPerLine) {
  const offsets = shuffled([0,1,2,3,4,5,6,7,8]).slice(0, maxPerLine);
  const positions = [];
  for (let layer = 0; layer < maxPerLine; layer += 1) {
    for (let row = 0; row < 9; row += 1) positions.push(row * 9 + ((row + offsets[layer]) % 9));
  }
  while (positions.length > clues) positions.splice(secureRandomInt(0, positions.length), 1);
  return positions;
}
function generateInfiniteSudokuPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 40) return { ...generateSudokuPuzzle(), infiniteStage: stage };
  const spec = sudoku9ClueSpec(stage);
  const solution = generateSudoku9Solution();
  const fixed = new Set(sudoku9CluePositions(spec.clues, spec.maxPerLine));
  const initialGrid = solution.map((value, index) => fixed.has(index) ? value : null);
  return { difficulty: "Standard", target: 81, numbers: solution, gameKey: "sudoku", initialGrid, infiniteStage: stage };
}
function validateInfiniteSudokuAnswer(puzzle, answer = {}) {
  const stage = Math.max(1, Math.floor(Number(puzzle?.infiniteStage || 1)));
  if (stage <= 40) return validateSudokuAnswer(puzzle, answer);
  const spec = sudoku9ClueSpec(stage);
  const solution = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  if (Number(puzzle?.target) !== 81 || !sudoku9SolutionIsValid(solution) || initialGrid.length !== 81) return false;
  const fixedIndices = initialGrid.map((v,i)=>v==null?-1:i).filter((i)=>i>=0);
  if (fixedIndices.length !== spec.clues) return false;
  const rowCounts = Array(9).fill(0), colCounts = Array(9).fill(0);
  for (const i of fixedIndices) {
    if (Number(initialGrid[i]) !== solution[i]) return false;
    rowCounts[Math.floor(i/9)] += 1; colCounts[i%9] += 1;
  }
  if (rowCounts.some((c)=>c>spec.maxPerLine) || colCounts.some((c)=>c>spec.maxPerLine)) return false;
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  if (!sudoku9SolutionIsValid(grid)) return false;
  for (const i of fixedIndices) if (grid[i] !== Number(initialGrid[i])) return false;
  return true;
}

const NONOGRAM_SIZE = 5;
const NONOGRAM_CELLS = NONOGRAM_SIZE * NONOGRAM_SIZE;
const NONOGRAM_MAX_CLUES_PER_LINE = 2;

// Her şablon 5x5'tir, satır/sütun başına en fazla iki ipucu grubu üretir ve clue seti tek çözümlüdür.
// Ayrıca bütün 10 satır+sütun ipucunun içinde TAM 1 özel ipucu vardır:
// ya yalnız bir kez [5] ya da yalnız bir kez [2,2]. İkisi aynı bulmacada birlikte bulunmaz.
// İlk 8 şablon [5], son 8 şablon [2,2] türündedir; dönüşümler bu özelliği korur.
const NONOGRAM_PATTERNS = [
  "1101001011100101011101011",
  "1001111000110011011010110",
  "1111100111001111100110110",
  "0001001110100111000011111",
  "0011000110011100011111101",
  "0110100010111110110110111",
  "1011101111111101111010011",
  "1110011101101001001010111",
  "0000001110010001101011011",
  "1000101001111101001101001",
  "1011001100100001001011011",
  "0111011100111011101100010",
  "1011101010100011101010010",
  "1101100111100001000100000",
  "0101111010000111100101110",
  "0001110100110110000110000"
];

function nonogramLineClues(line) {
  const result = [];
  let run = 0;
  for (const value of line) {
    if (Number(value) === 1) run += 1;
    else if (run > 0) { result.push(run); run = 0; }
  }
  if (run > 0) result.push(run);
  return result;
}

function nonogramPatternRespectsClueLimit(solution) {
  if (!Array.isArray(solution) || solution.length !== NONOGRAM_CELLS) return false;
  if (!solution.every((v) => Number(v) === 0 || Number(v) === 1)) return false;

  const allClues = [];
  for (let row = 0; row < NONOGRAM_SIZE; row += 1) {
    const line = Array.from({ length: NONOGRAM_SIZE }, (_, col) => solution[row * NONOGRAM_SIZE + col]);
    const clues = nonogramLineClues(line);
    if (clues.length > NONOGRAM_MAX_CLUES_PER_LINE) return false;
    allClues.push(clues);
  }
  for (let col = 0; col < NONOGRAM_SIZE; col += 1) {
    const line = Array.from({ length: NONOGRAM_SIZE }, (_, row) => solution[row * NONOGRAM_SIZE + col]);
    const clues = nonogramLineClues(line);
    if (clues.length > NONOGRAM_MAX_CLUES_PER_LINE) return false;
    allClues.push(clues);
  }

  // Bulmacada özel ipucu TAM 1 kez bulunur: ya [5] ya da [2,2].
  // Bu sayım satır ve sütunların tamamı üzerinde yapılır; dolayısıyla aynı özel ipucu
  // ikinci bir satır/sütunda tekrarlanamaz ve iki özel tür aynı bulmacada birlikte olamaz.
  const specialCount = allClues.filter((clues) =>
    (clues.length === 1 && clues[0] === 5) ||
    (clues.length === 2 && clues[0] === 2 && clues[1] === 2)
  ).length;
  return specialCount === 1;
}

function transformNonogramPattern(bits, variant) {
  const source = Array.from({ length: NONOGRAM_SIZE }, (_, r) =>
    Array.from({ length: NONOGRAM_SIZE }, (_, c) => Number(bits[r * NONOGRAM_SIZE + c]))
  );
  const out = Array.from({ length: NONOGRAM_SIZE }, () => Array(NONOGRAM_SIZE).fill(0));
  for (let r = 0; r < NONOGRAM_SIZE; r += 1) for (let c = 0; c < NONOGRAM_SIZE; c += 1) {
    let rr = r, cc = c;
    if (variant & 1) cc = NONOGRAM_SIZE - 1 - cc;
    if (variant & 2) rr = NONOGRAM_SIZE - 1 - rr;
    if (variant & 4) { const t = rr; rr = cc; cc = t; }
    out[r][c] = source[rr][cc];
  }
  return out.flat();
}

function generateNonogramPuzzle() {
  const pattern = NONOGRAM_PATTERNS[secureRandomInt(0, NONOGRAM_PATTERNS.length)];
  const solution = transformNonogramPattern(pattern, secureRandomInt(0, 8));
  if (!nonogramPatternRespectsClueLimit(solution)) throw new Error("5x5 Nonogram ipucu/özel ipucu kuralı bozuldu.");
  return { difficulty: "Standard", target: NONOGRAM_CELLS, numbers: solution, gameKey: "nonogram", initialGrid: [] };
}

function validateNonogramAnswer(puzzle, answer = {}) {
  const cells = Array.isArray(answer?.cells) ? answer.cells : [];
  const solution = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  if (Number(puzzle?.target) !== NONOGRAM_CELLS || cells.length !== NONOGRAM_CELLS) return false;
  if (!nonogramPatternRespectsClueLimit(solution)) return false;
  return solution.every((expected, index) => expected === 1 ? Number(cells[index]) === 1 : Number(cells[index]) !== 1);
}

function resultFindApply(a, op, b) {
  if (op === 0) return a + b;
  if (op === 1) return a - b;
  if (op === 2) return a * b;
  if (op === 3) return b !== 0 ? a / b : null;
  return null;
}

function evaluateResultFind(nums, ops, ranges) {
  const values = nums.map(Number);
  const operators = ops.slice();
  const groups = ranges.slice().sort((a,b) => b[0]-a[0]);
  for (const [start, end] of groups) {
    if (end !== start + 1 || start < 0 || end >= values.length) return null;
    const inner = resultFindApply(values[start], operators[start], values[end]);
    if (inner == null) return null;
    values.splice(start, 2, inner);
    operators.splice(start, 1);
    // Earlier indexes are unaffected because groups processed right-to-left.
  }
  for (let i = 0; i < operators.length;) {
    if (operators[i] === 2 || operators[i] === 3) {
      const v = resultFindApply(values[i], operators[i], values[i+1]);
      if (v == null) return null;
      values.splice(i,2,v); operators.splice(i,1);
    } else i += 1;
  }
  let result = values[0];
  for (let i = 0; i < operators.length; i += 1) {
    result = resultFindApply(result, operators[i], values[i+1]);
    if (result == null) return null;
  }
  return result;
}

function resultFindBigIntGcd(a, b) {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) { const t = x % y; x = y; y = t; }
  return x === 0n ? 1n : x;
}

function normalizeResultFindFraction(numerator, denominator) {
  if (denominator === 0n) return null;
  let n = numerator;
  let d = denominator;
  if (d < 0n) { n = -n; d = -d; }
  const g = resultFindBigIntGcd(n, d);
  return { n: n / g, d: d / g };
}

function resultFindFractionApply(a, op, b) {
  if (!a || !b) return null;
  if (op === 0) return normalizeResultFindFraction(a.n * b.d + b.n * a.d, a.d * b.d);
  if (op === 1) return normalizeResultFindFraction(a.n * b.d - b.n * a.d, a.d * b.d);
  if (op === 2) return normalizeResultFindFraction(a.n * b.n, a.d * b.d);
  if (op === 3) return b.n !== 0n ? normalizeResultFindFraction(a.n * b.d, a.d * b.n) : null;
  return null;
}

function evaluateResultFindExact(nums, ops, ranges) {
  const values = nums.map((value) => ({ n: BigInt(value), d: 1n }));
  const operators = ops.slice();
  const groups = ranges.slice().sort((a, b) => b[0] - a[0]);
  for (const [start, end] of groups) {
    if (end !== start + 1 || start < 0 || end >= values.length) return null;
    const inner = resultFindFractionApply(values[start], operators[start], values[end]);
    if (!inner) return null;
    values.splice(start, 2, inner);
    operators.splice(start, 1);
  }
  for (let i = 0; i < operators.length;) {
    if (operators[i] === 2 || operators[i] === 3) {
      const value = resultFindFractionApply(values[i], operators[i], values[i + 1]);
      if (!value) return null;
      values.splice(i, 2, value);
      operators.splice(i, 1);
    } else {
      i += 1;
    }
  }
  let result = values[0];
  for (let i = 0; i < operators.length; i += 1) {
    result = resultFindFractionApply(result, operators[i], values[i + 1]);
    if (!result) return null;
  }
  return result;
}

function evaluateResultFindExactNonNegative(nums, ops, ranges) {
  const values = nums.map((value) => ({ n: BigInt(value), d: 1n }));
  const operators = ops.slice();
  const groups = ranges.slice().sort((a, b) => b[0] - a[0]);
  const nonNegative = (value) => value && value.d > 0n && value.n >= 0n;

  // Standart işlem önceliğinde önce parantezler çözülür. Her parantez ara sonucu
  // sıfırın altında olamaz (parantez içi için mevcut daha sıkı >0 kuralı ayrıca korunur).
  for (const [start, end] of groups) {
    if (end !== start + 1 || start < 0 || end >= values.length) return null;
    const inner = resultFindFractionApply(values[start], operators[start], values[end]);
    if (!nonNegative(inner)) return null;
    values.splice(start, 2, inner);
    operators.splice(start, 1);
  }

  // Sonra çarpma/bölmeler. Pozitif girdiler normalde negatife düşmez; yine de burada
  // açıkça kontrol ederek gelecekteki üretici değişikliklerine karşı kuralı sabitliyoruz.
  for (let i = 0; i < operators.length;) {
    if (operators[i] === 2 || operators[i] === 3) {
      const operation = operators[i];
      const value = resultFindFractionApply(values[i], operation, values[i + 1]);
      if (!nonNegative(value)) return null;
      // Sonucu Bul'da bölme hiçbir modda kesirli ara sonuç üretemez.
      // Bu özellikle parantez ile bağlı ÷ işlemlerini de tam sayıya zorlar.
      if (operation === 3 && value.d !== 1n) return null;
      values.splice(i, 2, value);
      operators.splice(i, 1);
    } else {
      i += 1;
    }
  }

  // En son toplama/çıkarma soldan sağa yürür. Örn. 71 - 27×3 ifadesinde 27×3=81
  // olduktan sonra 71-81=-10 ara sonucu oluşacağı için bulmaca reddedilir.
  let result = values[0];
  if (!nonNegative(result)) return null;
  for (let i = 0; i < operators.length; i += 1) {
    result = resultFindFractionApply(result, operators[i], values[i + 1]);
    if (!nonNegative(result)) return null;
  }
  return result;
}

function generateResultFindPuzzle() {
  // Sonsuz dışındaki bütün modlar: tam 7 sayı ve TAM 1 parantezli grup.
  // Parantez içi yalnız +/− ve sonucu 1..10'dur. Parantezin dışarıyla yalnız bir
  // ×/÷ bağlantısı vardır; bu bağlantıdaki dış sayı öbür tarafında tekrar ×/÷
  // bağlantısına giremez. Standart işlem önceliğinin hiçbir ara sonucu negatif
  // olamaz ve tüm bölmeler tam sayı sonuçlu olmak zorundadır.
  const count = 7;

  for (let attempt = 0; attempt < 40000; attempt += 1) {
    const nums = Array.from({ length: count }, () => secureRandomInt(2, 31));
    const ops = Array.from({ length: count - 1 }, () => secureRandomInt(0, 4));
    const start = secureRandomInt(0, count - 1);
    const end = start + 1;
    const ranges = [[start, end]];

    // Parantez içini doğrudan 1..10 aralığında üret.
    ops[start] = secureRandomInt(0, 2); // 0:+, 1:-
    if (ops[start] === 0) {
      nums[start] = secureRandomInt(2, 9);
      nums[end] = secureRandomInt(2, 11 - nums[start]);
    } else {
      nums[end] = secureRandomInt(2, 21);
      const maxDiff = Math.min(10, 30 - nums[end]);
      if (maxDiff < 1) continue;
      nums[start] = nums[end] + secureRandomInt(1, maxDiff + 1);
    }
    const inner = resultFindApply(nums[start], ops[start], nums[end]);
    if (!Number.isInteger(inner) || inner < 1 || inner > 10) continue;

    // Parantezin yalnız bir tarafında ×/÷ bağlantısı olsun.
    const canLeft = start > 0;
    const canRight = end < count - 1;
    if (!canLeft && !canRight) continue;
    const useLeft = canLeft && (!canRight || secureRandomInt(0, 2) === 0);

    if (useLeft) {
      const linkOp = start - 1;
      ops[linkOp] = secureRandomInt(2, 4); // × veya ÷
      // Parantezin öbür tarafı yüksek öncelikli olamaz.
      if (end < ops.length) ops[end] = secureRandomInt(0, 2);
      // Paranteze bağlı dış sayı (start-1) öbür tarafta tekrar ×/÷ olamaz.
      if (linkOp - 1 >= 0) ops[linkOp - 1] = secureRandomInt(0, 2);

      // Dış sayı ÷ parantez ise sonuç tam sayı olsun.
      if (ops[linkOp] === 3) {
        const multiplier = secureRandomInt(1, Math.max(2, Math.floor(30 / inner) + 1));
        nums[start - 1] = inner * multiplier;
        if (nums[start - 1] < 2 || nums[start - 1] > 30) continue;
      }
    } else {
      const linkOp = end;
      ops[linkOp] = secureRandomInt(2, 4); // × veya ÷
      if (start - 1 >= 0) ops[start - 1] = secureRandomInt(0, 2);
      // Paranteze bağlı dış sayı (end+1) öbür tarafta tekrar ×/÷ olamaz.
      if (linkOp + 1 < ops.length) ops[linkOp + 1] = secureRandomInt(0, 2);

      // Parantez ÷ dış sayı ise tam sayı bölüm üret.
      if (ops[linkOp] === 3) {
        const divisors = [];
        for (let value = 2; value <= Math.min(30, inner); value += 1) {
          if (inner % value === 0) divisors.push(value);
        }
        if (divisors.length === 0) continue;
        nums[end + 1] = divisors[secureRandomInt(0, divisors.length)];
      }
    }

    // Tam olarak tek dış ×/÷ bağlantısı olduğunu ve dış sayının başka bir ×/÷
    // zincirine girmediğini tekrar doğrula.
    const outerCandidates = [];
    if (start > 0) outerCandidates.push({ opIndex: start - 1, numberIndex: start - 1, side: "left" });
    if (end < count - 1) outerCandidates.push({ opIndex: end, numberIndex: end + 1, side: "right" });
    const high = outerCandidates.filter(({ opIndex }) => ops[opIndex] === 2 || ops[opIndex] === 3);
    if (high.length !== 1) continue;
    const link = high[0];
    const otherOpIndex = link.side === "left" ? link.opIndex - 1 : link.opIndex + 1;
    if (otherOpIndex >= 0 && otherOpIndex < ops.length && (ops[otherOpIndex] === 2 || ops[otherOpIndex] === 3)) continue;

    const exactResult = evaluateResultFindExactNonNegative(nums, ops, ranges);
    if (!exactResult || exactResult.d !== 1n) continue;
    if (exactResult.n <= 0n || exactResult.n > 100n) continue;

    const integerResult = Number(exactResult.n);
    const encoding = [count, ...nums, ...ops, 1, start, end];
    return { difficulty: "Standard", target: integerResult, numbers: encoding, gameKey: "result_find", initialGrid: [] };
  }

  // (6+4) × 3 + 8 - 2 + 5 - 1 = 40. Tek parantez, tek × bağlantısı;
  // parantez sonucu 10 ve hiçbir ara sonuç negatife/kesre düşmez.
  return {
    difficulty: "Standard", target: 40,
    numbers: [7, 6,4,3,8,2,5,1, 0,2,0,1,0,1, 1,0,1],
    gameKey: "result_find", initialGrid: [],
  };
}


function infiniteResultFindConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 20) return { count: 3, valueMax: 10, resultMax: 99, parens: 0, parenMulMax: 0, outsideMulMax: 999 };
  if (stage <= 40) return { count: 5, valueMax: 15, resultMax: 99, parens: 0, parenMulMax: 0, outsideMulMax: 999 };
  if (stage <= 60) return { count: 7, valueMax: 20, resultMax: 199, parens: 1, parenMulMax: 5, outsideMulMax: 12 };
  if (stage <= 80) return { count: 9, valueMax: 30, resultMax: 299, parens: 2, parenMulMax: 7, outsideMulMax: 16 };
  if (stage <= 100) return { count: 11, valueMax: 40, resultMax: 399, parens: 2, parenMulMax: 9, outsideMulMax: 20 };
  return { count: 13, valueMax: 50, resultMax: 499, parens: 3, parenMulMax: 12, outsideMulMax: 30 };
}
function resultFindRangesValidForConfig(nums, ops, ranges, cfg) {
  if (ranges.length !== cfg.parens) return false;
  const used = new Set();
  const externalNumbers = new Set();
  for (const [start,end] of ranges) {
    if (end !== start + 1 || start < 0 || end >= nums.length || used.has(start) || used.has(end)) return false;
    used.add(start); used.add(end);
    if (![0,1].includes(ops[start])) return false;
    const inner = resultFindApply(nums[start], ops[start], nums[end]);
    // Parantez içi sonuç HER ZAMAN pozitif ve 30'dan küçük olmalı.
    if (!Number.isInteger(inner) || inner <= 0 || inner >= 30) return false;
    const outerCandidates = [];
    if (start > 0) outerCandidates.push({ opIndex:start-1, numberIndex:start-1, side:"left" });
    if (end < nums.length-1) outerCandidates.push({ opIndex:end, numberIndex:end+1, side:"right" });
    const high = outerCandidates.filter(({opIndex}) => ops[opIndex] === 2 || ops[opIndex] === 3);
    // Her parantezin dışarıyla yalnız tek ×/÷ bağlantısı olabilir.
    if (high.length !== 1) return false;
    const link = high[0];
    // Aynı dış sayı iki ayrı parantezin bağlantı sayısı olarak kullanılamaz.
    if (externalNumbers.has(link.numberIndex)) return false;
    externalNumbers.add(link.numberIndex);
    if (ops[link.opIndex] === 2 && nums[link.numberIndex] > cfg.parenMulMax) return false;

    // Paranteze ×/÷ ile bağlanan dış sayı, öbür tarafında başka bir sayı ile
    // tekrar ×/÷ ilişkisine giremez. Örn: a × (b+c) × d veya
    // d × a × (b+c) gibi zincirler bu sayı için yasaktır.
    const otherOpIndex = link.side === "left" ? link.opIndex - 1 : link.opIndex + 1;
    if (otherOpIndex >= 0 && otherOpIndex < ops.length && (ops[otherOpIndex] === 2 || ops[otherOpIndex] === 3)) {
      return false;
    }
  }
  for (let i = 0; i < ops.length; i += 1) {
    if (ops[i] !== 2) continue;
    const touchesParen = ranges.some(([a,b]) => i === a-1 || i === b);
    if (!touchesParen && (nums[i] > cfg.outsideMulMax || nums[i+1] > cfg.outsideMulMax)) return false;
  }
  return true;
}
function generateInfiniteResultFindPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteResultFindConfig(stage);
  for (let attempt = 0; attempt < 12000; attempt += 1) {
    const nums = Array.from({ length: cfg.count }, () => secureRandomInt(2, cfg.valueMax + 1));
    const ops = Array.from({ length: cfg.count - 1 }, () => secureRandomInt(0, 4));
    const ranges = [];
    if (cfg.parens > 0) {
      const starts = shuffled(Array.from({ length: cfg.count - 1 }, (_,i)=>i)).filter((start) => start !== 4);
      for (const start of starts) {
        if (ranges.length >= cfg.parens) break;
        if (ranges.some(([a,b]) => Math.abs(start-a) <= 2 || Math.abs(start-b) <= 1)) continue;
        ranges.push([start,start+1]);
      }
      if (ranges.length !== cfg.parens) continue;
      ranges.sort((a,b)=>a[0]-b[0]);
      for (const [start,end] of ranges) {
        ops[start] = secureRandomInt(0,2); // parantez içi + veya -

        // Parantez içi sonucu üretim anında 1..29 aralığına zorla.
        // Böylece doğrulayıcıya bırakılmış şansa bağlı bir <30 durumu kalmaz.
        if (ops[start] === 0) {
          // a + b < 30, a/b >= 2
          const leftMax = Math.min(cfg.valueMax, 27);
          nums[start] = secureRandomInt(2, leftMax + 1);
          const rightMax = Math.min(cfg.valueMax, 29 - nums[start]);
          if (rightMax < 2) { nums[start] = 2; nums[end] = 2; }
          else nums[end] = secureRandomInt(2, rightMax + 1);
        } else {
          // 1 <= a - b <= 29
          const rightMax = Math.max(2, cfg.valueMax - 1);
          nums[end] = secureRandomInt(2, rightMax + 1);
          const maxDiff = Math.min(29, cfg.valueMax - nums[end]);
          if (maxDiff < 1) { nums[end] = 2; nums[start] = 3; }
          else nums[start] = nums[end] + secureRandomInt(1, maxDiff + 1);
        }

        const useLeft = start > 0 && (end === cfg.count-1 || secureRandomInt(0,2)===0);
        if (useLeft) {
          ops[start-1] = secureRandomInt(2,4);
          if (ops[start-1]===2 && nums[start-1] > cfg.parenMulMax) nums[start-1] = secureRandomInt(2, cfg.parenMulMax+1);
          // Paranteze bağlanan dış sayının diğer tarafı yalnız + veya - olabilir.
          if (start - 2 >= 0) ops[start-2] = secureRandomInt(0,2);
        } else {
          ops[end] = secureRandomInt(2,4);
          if (end+1 < nums.length && ops[end]===2 && nums[end+1] > cfg.parenMulMax) nums[end+1] = secureRandomInt(2, cfg.parenMulMax+1);
          if (end + 1 < ops.length) ops[end+1] = secureRandomInt(0,2);
          if (start > 0 && (ops[start-1]===2 || ops[start-1]===3)) ops[start-1] = secureRandomInt(0,2);
        }
      }
    }
    for (let i = 0; i < ops.length; i += 1) {
      const touchesParen = ranges.some(([a,b]) => i === a-1 || i === b);
      if (!touchesParen && ops[i]===2 && (nums[i] > cfg.outsideMulMax || nums[i+1] > cfg.outsideMulMax)) {
        if (nums[i] > cfg.outsideMulMax) nums[i] = secureRandomInt(2, cfg.outsideMulMax+1);
        if (nums[i+1] > cfg.outsideMulMax) nums[i+1] = secureRandomInt(2, cfg.outsideMulMax+1);
      }
    }
    if (!resultFindRangesValidForConfig(nums, ops, ranges, cfg)) continue;
    const exact = evaluateResultFindExactNonNegative(nums, ops, ranges);
    if (!exact || exact.d !== 1n || exact.n <= 0n || exact.n > BigInt(cfg.resultMax)) continue;
    const encoding = [cfg.count, ...nums, ...ops, cfg.parens, ...ranges.flat()];
    return { difficulty:"Standard", target:Number(exact.n), numbers:encoding, gameKey:"result_find", initialGrid:[], infiniteStage:stage };
  }
  throw new Error("Sonsuz Sonucu Bul bulmacası üretilemedi.");
}

function validateResultFindAnswer(puzzle, answer = {}) {
  const result = Number(answer?.result);
  return Number.isInteger(result) && result === Number(puzzle?.target);
}



function integerMultisetKey(values) {
  if (!Array.isArray(values)) return "";
  return values.map((value) => Number(value)).sort((a, b) => a - b).join(",");
}

function gcdPositive(a, b) {
  let x = Math.abs(Number(a) || 0);
  let y = Math.abs(Number(b) || 0);
  while (y !== 0) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x || 1;
}

const RATIO_PROPORTION_ALLOWED_BASES = Object.freeze([
  [1, 2], [2, 3], [1, 4], [1, 3], [1, 5],
  [2, 1], [3, 2], [4, 1], [3, 1], [5, 1],
]);

function ratioProportionBaseAllowed(numerator, denominator) {
  const gcd = gcdPositive(numerator, denominator);
  const n = Math.floor(Number(numerator) / gcd);
  const d = Math.floor(Number(denominator) / gcd);
  return RATIO_PROPORTION_ALLOWED_BASES.some(([allowedN, allowedD]) => n === allowedN && d === allowedD);
}

function ratioPuzzleEncodingValid(puzzle) {
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  const pairCount = Number(puzzle?.target);
  if (![4, 6].includes(pairCount) || numbers.length !== pairCount * 2 || initialGrid.length !== pairCount * 2) return false;
  if (numbers.some((value) => !Number.isInteger(value) || value <= 0 || value > 100)) return false;
  if (initialGrid.filter((value) => value !== null && value !== undefined).length !== pairCount - 1) return false;
  for (let i = 0; i < numbers.length; i += 1) {
    if (initialGrid[i] !== null && initialGrid[i] !== undefined && Number(initialGrid[i]) !== numbers[i]) return false;
  }
  const n0 = numbers[0];
  const d0 = numbers[1];
  if (!ratioProportionBaseAllowed(n0, d0)) return false;
  const numerators = [];
  for (let pair = 0; pair < pairCount; pair += 1) {
    const n = numbers[pair * 2];
    const d = numbers[pair * 2 + 1];
    if (n * d0 !== n0 * d) return false;
    numerators.push(n);
  }
  return new Set(numerators).size === pairCount;
}

function generateRatioProportionPuzzle(pairCount = 6, fixedCount = 5, maxValue = 100, twoPlayerVariant = false) {
  const safePairCount = pairCount === 4 ? 4 : 6;
  const safeFixedCount = Math.max(0, Math.min(safePairCount * 2, Number(fixedCount) || (safePairCount - 1)));
  const safeMaxValue = Math.max(12, Math.min(100, Number(maxValue) || 100));
  for (let attempt = 0; attempt < 2000; attempt += 1) {
    const [numerator, denominator] = RATIO_PROPORTION_ALLOWED_BASES[
      secureRandomInt(0, RATIO_PROPORTION_ALLOWED_BASES.length)
    ];
    const maxMultiplier = Math.floor(safeMaxValue / Math.max(numerator, denominator));
    if (maxMultiplier < safePairCount) continue;
    const multipliers = shuffled(Array.from({ length: maxMultiplier }, (_, i) => i + 1)).slice(0, safePairCount);
    const numbers = [];
    for (const multiplier of multipliers) numbers.push(numerator * multiplier, denominator * multiplier);
    const fixed = new Set(shuffled(Array.from({ length: safePairCount * 2 }, (_, i) => i)).slice(0, safeFixedCount));
    const initialGrid = numbers.map((value, index) => fixed.has(index) ? value : null);
    const puzzle = {
      difficulty: "Standard", target: safePairCount, numbers, gameKey: "ratio_proportion", initialGrid,
      ...(twoPlayerVariant ? { twoPlayerVariant: true } : {}),
    };
    if (ratioPuzzleEncodingValid(puzzle)) return puzzle;
  }
  if (safePairCount === 4) {
    return {
      difficulty: "Standard", target: 4, numbers: [1,2,2,4,3,6,4,8], gameKey: "ratio_proportion",
      initialGrid: [1,null,null,4,3,null,null,null], twoPlayerVariant: true,
    };
  }
  return {
    difficulty: "Standard", target: 6,
    numbers: [1,2,2,4,3,6,4,8,5,10,6,12], gameKey: "ratio_proportion",
    initialGrid: [1,null,null,4,3,null,null,8,null,null,6,null],
  };
}

function generateTwoPlayerRatioProportionPuzzle() {
  // Normal İkili Oyun: 4 orantı (8 sayı), başlangıçta 3 hazır taş.
  return generateRatioProportionPuzzle(4, 3, 30, true);
}

function validateRatioProportionAnswer(puzzle, answer = {}) {
  if (!ratioPuzzleEncodingValid(puzzle)) return false;
  const pairCount = Number(puzzle?.target);
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  if (grid.length !== pairCount * 2 || grid.some((value) => !Number.isInteger(value) || value <= 0 || value > 100)) return false;
  if (integerMultisetKey(grid) !== integerMultisetKey(puzzle.numbers)) return false;
  const n0 = grid[0];
  const d0 = grid[1];
  const numerators = [];
  for (let pair = 0; pair < pairCount; pair += 1) {
    const n = grid[pair * 2];
    const d = grid[pair * 2 + 1];
    if (n * d0 !== n0 * d) return false;
    numerators.push(n);
  }
  return new Set(numerators).size === pairCount;
}

function totalMatchPuzzleEncodingValid(puzzle) {
  const target = Number(puzzle?.target);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  if (!Number.isInteger(target) || target < 10 || target > 18 || numbers.length !== 56) return false;
  if (numbers.some((value) => !Number.isInteger(value) || value <= 0 || value >= target)) return false;
  const counts = new Map();
  for (const value of numbers) counts.set(value, (counts.get(value) || 0) + 1);
  for (const [value, count] of counts.entries()) {
    const complement = target - value;
    if (value === complement) {
      if (count % 2 !== 0) return false;
    } else if ((counts.get(complement) || 0) !== count) {
      return false;
    }
  }
  return true;
}

function generateTotalMatchPuzzle() {
  const target = secureRandomInt(10, 19);
  const values = [];
  for (let pair = 0; pair < 28; pair += 1) {
    const left = secureRandomInt(1, target);
    values.push(left, target - left);
  }
  const numbers = shuffled(values);
  return { difficulty: "Standard", target, numbers, gameKey: "total_match", initialGrid: [] };
}


function infiniteTotalMatchTargetRange(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 40) return [6,20];
  if (stage <= 80) return [20,40];
  if (stage <= 120) return [40,60];
  return [50,100];
}
function generateInfiniteTotalMatchPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const [minTarget,maxTarget] = infiniteTotalMatchTargetRange(stage);
  const target = secureRandomInt(minTarget, maxTarget + 1);
  const values = [];
  for (let pair=0; pair<28; pair+=1) {
    const left = secureRandomInt(1, target);
    values.push(left, target-left);
  }
  return { difficulty:"Standard", target, numbers:shuffled(values), gameKey:"total_match", initialGrid:[], infiniteStage:stage };
}
function validateInfiniteTotalMatchAnswer(puzzle, answer = {}) {
  const [minTarget,maxTarget] = infiniteTotalMatchTargetRange(puzzle?.infiniteStage);
  const target = Number(puzzle?.target), numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  if (!Number.isInteger(target) || target < minTarget || target > maxTarget || numbers.length !== 56) return false;
  const counts = new Map();
  for (const value of numbers) {
    if (!Number.isInteger(value) || value <= 0 || value >= target) return false;
    counts.set(value,(counts.get(value)||0)+1);
  }
  for (const [value,count] of counts.entries()) {
    const comp=target-value;
    if (value===comp ? count%2!==0 : (counts.get(comp)||0)!==count) return false;
  }
  const remaining = Array.isArray(answer?.remaining) ? answer.remaining : [];
  return remaining.length===56 && remaining.every((value)=>value==null);
}

function validateTotalMatchAnswer(puzzle, answer = {}) {
  if (!totalMatchPuzzleEncodingValid(puzzle)) return false;
  const remaining = Array.isArray(answer?.remaining) ? answer.remaining : [];
  return remaining.length === 56 && remaining.every((value) => value === null || value === undefined);
}

function tripleBalancePuzzleEncodingValid(puzzle) {
  const target = Number(puzzle?.target);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  if (!Number.isInteger(target) || target < 40 || target > 180 || numbers.length !== 24) return false;
  if (numbers.some((value) => !Number.isInteger(value) || value <= 0 || value > 60) || new Set(numbers).size !== 24) return false;
  if (numbers.reduce((sum, value) => sum + value, 0) !== target * 4) return false;
  const sums = [0,1,2,3].map((group) => numbers.slice(group * 6, group * 6 + 6).reduce((a, b) => a + b, 0));
  // Başlangıçta dört kabın hiçbirisi denge sayısına eşit olamaz.
  return sums.every((sum) => sum !== target);
}

function generateTripleBalancePuzzle() {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    // 24 ardışık ve benzersiz taş. Uçlardan eşlenen her üç çift bir kabın hedefini verir;
    // dolayısıyla her üretilen setin 4x6 çözümü garantilidir.
    const shift = secureRandomInt(0, 18);
    const solution = Array.from({ length: 24 }, (_, index) => index + 1 + shift);
    const target = 75 + 6 * shift;
    for (let shuffleAttempt = 0; shuffleAttempt < 80; shuffleAttempt += 1) {
      const numbers = shuffled(solution);
      const puzzle = { difficulty: "Standard", target, numbers, gameKey: "triple_balance", initialGrid: [] };
      if (tripleBalancePuzzleEncodingValid(puzzle)) return puzzle;
    }
  }
  return {
    difficulty: "Standard", target: 75,
    numbers: [1,2,3,16,17,21, 4,5,6,15,19,22, 7,8,9,14,20,24, 10,11,12,13,18,23],
    gameKey: "triple_balance", initialGrid: []
  };
}

function validateTripleBalanceAnswer(puzzle, answer = {}) {
  if (!tripleBalancePuzzleEncodingValid(puzzle)) return false;
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  if (grid.length !== 24 || grid.some((value) => !Number.isInteger(value))) return false;
  if (integerMultisetKey(grid) !== integerMultisetKey(puzzle.numbers)) return false;
  return [0,1,2,3].every((group) => grid.slice(group * 6, group * 6 + 6)
    .reduce((a, b) => a + b, 0) === Number(puzzle.target));
}

function sortOrderExpressionResult(numbers, expressionIndex) {
  if (!Array.isArray(numbers) || numbers.length !== 30) return null;
  const base = expressionIndex * 3;
  const a = Number(numbers[base]);
  const op = Number(numbers[base + 1]);
  const b = Number(numbers[base + 2]);
  if (![a, op, b].every(Number.isInteger)) return null;
  if (op === 0) return a + b;
  if (op === 1) return a - b;
  if (op === 2) return a * b;
  if (op === 3) return b !== 0 && a % b === 0 ? a / b : null;
  return null;
}

function createSortExpression(op, usedResults) {
  if (op === 2) {
    const candidates = [];
    for (let a = 2; a <= 20; a += 1) for (let b = 2; b <= 20; b += 1) {
      const result = a * b;
      if (result >= 40 && result <= 80 && !usedResults.has(result)) candidates.push([a, op, b, result]);
    }
    return candidates.length ? candidates[secureRandomInt(0, candidates.length)] : null;
  }
  if (op === 3) {
    const candidates = [];
    for (let result = 40; result <= 80; result += 1) for (let b = 2; b <= 8; b += 1) {
      const a = result * b;
      if (a <= 150 && !usedResults.has(result)) candidates.push([a, op, b, result]);
    }
    return candidates.length ? candidates[secureRandomInt(0, candidates.length)] : null;
  }
  const availableResults = shuffled(Array.from({ length: 41 }, (_, i) => i + 40).filter((result) => !usedResults.has(result)));
  for (const result of availableResults) {
    if (op === 0) {
      const a = secureRandomInt(2, result - 1);
      const b = result - a;
      if (a <= 150 && b <= 150 && b > 0) return [a, op, b, result];
    } else {
      const maxB = Math.min(60, 150 - result);
      if (maxB >= 2) {
        const b = secureRandomInt(2, maxB + 1);
        const a = result + b;
        return [a, op, b, result];
      }
    }
  }
  return null;
}

function sortOrderPuzzleEncodingValid(puzzle) {
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  if (Number(puzzle?.target) !== 10 || numbers.length !== 30) return false;
  const results = [];
  const ops = [];
  for (let index = 0; index < 10; index += 1) {
    const a = numbers[index * 3];
    const op = numbers[index * 3 + 1];
    const b = numbers[index * 3 + 2];
    if (!Number.isInteger(a) || !Number.isInteger(b) || a < 0 || b < 0 || a > 150 || b > 150 || !Number.isInteger(op) || op < 0 || op > 3) return false;
    if ((op === 2 || op === 3) && (a === 1 || b === 1)) return false;
    const result = sortOrderExpressionResult(numbers, index);
    if (!Number.isInteger(result) || result < 40 || result > 80) return false;
    results.push(result);
    ops.push(op);
  }
  if (new Set(results).size !== 10 || new Set(ops).size !== 4) return false;
  return !results.every((value, index) => index === 0 || results[index - 1] < value);
}

function generateSortOrderPuzzle() {
  for (let attempt = 0; attempt < 300; attempt += 1) {
    const ops = shuffled([0,1,2,3,0,1,2,3,0,1]);
    const usedResults = new Set();
    const expressions = [];
    let failed = false;
    for (const op of ops) {
      const expression = createSortExpression(op, usedResults);
      if (!expression) { failed = true; break; }
      usedResults.add(expression[3]);
      expressions.push(expression.slice(0, 3));
    }
    if (failed) continue;
    const shuffledExpressions = shuffled(expressions);
    const numbers = shuffledExpressions.flat();
    const puzzle = { difficulty: "Standard", target: 10, numbers, gameKey: "sort_order", initialGrid: [] };
    if (sortOrderPuzzleEncodingValid(puzzle)) return puzzle;
  }
  return {
    difficulty: "Standard",
    target: 10,
    numbers: [10,2,7,65,1,20,142,3,2,25,0,25,39,0,41,6,2,9,100,1,25,120,3,2,30,0,35,70,1,8],
    gameKey: "sort_order",
    initialGrid: [],
  };
}

function validateSortOrderAnswer(puzzle, answer = {}) {
  if (!sortOrderPuzzleEncodingValid(puzzle)) return false;
  const order = Array.isArray(answer?.order) ? answer.order.map(Number) : [];
  if (order.length !== 10 || order.some((value) => !Number.isInteger(value) || value < 0 || value >= 10) || new Set(order).size !== 10) return false;
  const results = order.map((index) => sortOrderExpressionResult(puzzle.numbers, index));
  return results.every((value, index) => Number.isInteger(value) && (index === 0 || results[index - 1] < value));
}

function buildPyramid15(bottom) {
  if (!Array.isArray(bottom) || bottom.length !== 5) return [];
  const rows = [bottom.map(Number)];
  for (let size = 4; size >= 1; size -= 1) {
    const lower = rows[0];
    const upper = Array.from({ length: size }, (_, i) => lower[i] + lower[i + 1]);
    rows.unshift(upper);
  }
  return rows.flat();
}

function dualPyramidEncodingValid(puzzle) {
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  if (Number(puzzle?.target) !== 30 || numbers.length !== 30 || initialGrid.length !== 30) return false;
  if (initialGrid.filter((value) => value !== null && value !== undefined).length !== 12) return false;
  for (let i = 0; i < 30; i += 1) {
    if (!Number.isInteger(numbers[i]) || numbers[i] <= 0) return false;
    if (initialGrid[i] !== null && initialGrid[i] !== undefined && Number(initialGrid[i]) !== numbers[i]) return false;
  }
  for (let pyramid = 0; pyramid < 2; pyramid += 1) {
    const offset = pyramid * 15;
    const bottom = numbers.slice(offset + 10, offset + 15);
    if (bottom.length !== 5 || new Set(bottom).size !== 5 || bottom.some((value) => value < 1 || value > 7)) return false;
    for (let row = 0; row < 4; row += 1) {
      const start = row * (row + 1) / 2;
      const lowerStart = (row + 1) * (row + 2) / 2;
      for (let col = 0; col <= row; col += 1) {
        if (numbers[offset + start + col] !== numbers[offset + lowerStart + col] + numbers[offset + lowerStart + col + 1]) return false;
      }
    }
  }
  return true;
}

function generateDualPyramidPuzzle() {
  const range = Array.from({ length: 7 }, (_, i) => i + 1);
  const firstBottom = shuffled(range).slice(0, 5);
  const secondBottom = shuffled(range).slice(0, 5);
  const numbers = [...buildPyramid15(firstBottom), ...buildPyramid15(secondBottom)];
  const fixedFirst = shuffled(Array.from({ length: 15 }, (_, i) => i)).slice(0, 6);
  const fixedSecond = shuffled(Array.from({ length: 15 }, (_, i) => i + 15)).slice(0, 6);
  const fixed = new Set([...fixedFirst, ...fixedSecond]);
  const initialGrid = numbers.map((value, index) => fixed.has(index) ? value : null);
  return { difficulty: "Standard", target: 30, numbers, gameKey: "dual_pyramid", initialGrid };
}

function validateDualPyramidAnswer(puzzle, answer = {}) {
  if (!dualPyramidEncodingValid(puzzle)) return false;
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  return grid.length === 30 && grid.every((value, index) => Number.isInteger(value) && value === Number(puzzle.numbers[index]));
}


const WRONG_NUMBERS_COUNT = 5;
const WRONG_NUMBERS_PLUS = 0;
const WRONG_NUMBERS_MINUS = 1;
const WRONG_NUMBERS_MULTIPLY = 2;
const WRONG_NUMBERS_DIVIDE = 3;

function wrongNumbersEvaluateFlat(values, operators) {
  if (!Array.isArray(values) || values.length === 0 || operators.length !== values.length - 1) return null;
  const nums = values.map(Number), ops = operators.map(Number);
  if (nums.some((n) => !Number.isFinite(n))) return null;
  const workNums = [nums[0]], workOps = [];
  for (let i = 0; i < ops.length; i += 1) {
    const op = ops[i], right = nums[i + 1];
    if (op === WRONG_NUMBERS_MULTIPLY || op === WRONG_NUMBERS_DIVIDE) {
      const left = workNums.pop();
      if (op === WRONG_NUMBERS_DIVIDE && Math.abs(right) < 1e-12) return null;
      workNums.push(op === WRONG_NUMBERS_MULTIPLY ? left * right : left / right);
    } else { workOps.push(op); workNums.push(right); }
  }
  let result = workNums[0];
  for (let i = 0; i < workOps.length; i += 1) result = workOps[i] === WRONG_NUMBERS_PLUS ? result + workNums[i + 1] : result - workNums[i + 1];
  return Number.isFinite(result) ? result : null;
}

function wrongNumbersEvaluate(values, operators, parenStart) {
  if (!Array.isArray(values) || values.length !== WRONG_NUMBERS_COUNT || !Array.isArray(operators) || operators.length !== 4) return null;
  if (!Number.isInteger(parenStart) || parenStart < 0 || parenStart > 3) return null;
  const innerOp = operators[parenStart];
  if (innerOp !== WRONG_NUMBERS_PLUS && innerOp !== WRONG_NUMBERS_MINUS) return null;
  const inner = innerOp === WRONG_NUMBERS_PLUS ? values[parenStart] + values[parenStart + 1] : values[parenStart] - values[parenStart + 1];
  if (!(inner > 0) || inner > 25) return null;
  const collapsedValues = [], collapsedOps = [];
  for (let i = 0; i < values.length; i += 1) {
    if (i === parenStart) { collapsedValues.push(inner); i += 1; } else collapsedValues.push(values[i]);
  }
  for (let i = 0; i < operators.length; i += 1) if (i !== parenStart) collapsedOps.push(operators[i]);
  return wrongNumbersEvaluateFlat(collapsedValues, collapsedOps);
}

function wrongNumbersParenthesisLimitsValid(values, operators, parenStart) {
  if (!Array.isArray(values) || !Array.isArray(operators)) return false;
  const innerOp = operators[parenStart];
  const inner = innerOp === WRONG_NUMBERS_PLUS
    ? Number(values[parenStart]) + Number(values[parenStart + 1])
    : innerOp === WRONG_NUMBERS_MINUS
      ? Number(values[parenStart]) - Number(values[parenStart + 1])
      : NaN;
  if (!Number.isFinite(inner) || inner <= 0 || inner > 25) return false;

  // Parantezin solundaki ×, parantezi values[parenStart - 1] ile; sağındaki × ise
  // values[parenStart + 2] ile çarpar. Çarpan dış sayı 5'i geçemez.
  if (parenStart > 0 && operators[parenStart - 1] === WRONG_NUMBERS_MULTIPLY) {
    if (Number(values[parenStart - 1]) > 5) return false;
  }
  if (parenStart + 1 < operators.length && operators[parenStart + 1] === WRONG_NUMBERS_MULTIPLY) {
    const rightExternalIndex = parenStart + 2;
    if (rightExternalIndex >= values.length || Number(values[rightExternalIndex]) > 5) return false;
  }
  return true;
}

function wrongNumbersEncodingValid(puzzle) {
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  if (numbers.length !== 10 || initialGrid.length !== WRONG_NUMBERS_COUNT) return false;
  const values = numbers.slice(0, WRONG_NUMBERS_COUNT);
  const operators = numbers.slice(WRONG_NUMBERS_COUNT, WRONG_NUMBERS_COUNT + 4);
  const parenStart = numbers[9];
  if (values.some((v) => !Number.isInteger(v) || v < 2 || v > 15) || new Set(values).size !== WRONG_NUMBERS_COUNT) return false;
  if (operators.some((v) => !Number.isInteger(v) || v < 0 || v > 3)) return false;
  if (!Number.isInteger(parenStart) || parenStart < 0 || parenStart > 3 || ![0,1].includes(operators[parenStart])) return false;
  const touching = [];
  if (parenStart > 0) touching.push(operators[parenStart - 1]);
  if (parenStart + 1 < operators.length) touching.push(operators[parenStart + 1]);
  if (touching.filter((op) => op === WRONG_NUMBERS_MULTIPLY || op === WRONG_NUMBERS_DIVIDE).length !== 1) return false;
  if (!wrongNumbersParenthesisLimitsValid(values, operators, parenStart)) return false;
  if (initialGrid.filter((v) => v == null).length !== 1) return false;
  for (let i = 0; i < WRONG_NUMBERS_COUNT; i += 1) if (initialGrid[i] != null && Number(initialGrid[i]) !== values[i]) return false;
  const result = wrongNumbersEvaluate(values, operators, parenStart);
  return Number.isFinite(result) && Math.abs(result - Math.round(result)) < 1e-8 && Math.round(result) === Number(puzzle.target) && result >= 1 && result <= 100;
}

function generateWrongNumbersPuzzle() {
  for (let attempt = 0; attempt < 8000; attempt += 1) {
    const pool = Array.from({ length: 14 }, (_, i) => i + 2);
    for (let i = pool.length - 1; i > 0; i -= 1) { const j = secureRandomInt(0, i + 1); [pool[i], pool[j]] = [pool[j], pool[i]]; }
    const values = pool.slice(0, WRONG_NUMBERS_COUNT);
    const parenStart = secureRandomInt(1, 3); // 1 veya 2: parantezin iki yanında da dış işlem var.
    const operators = Array.from({ length: 4 }, () => secureRandomInt(0, 4));
    operators[parenStart] = secureRandomInt(0, 2);
    const multSideLeft = secureRandomInt(0, 2) === 0;
    operators[multSideLeft ? parenStart - 1 : parenStart + 1] = secureRandomInt(2, 4);
    operators[multSideLeft ? parenStart + 1 : parenStart - 1] = secureRandomInt(0, 2);
    const result = wrongNumbersEvaluate(values, operators, parenStart);
    if (!Number.isFinite(result) || Math.abs(result - Math.round(result)) > 1e-8) continue;
    const target = Math.round(result);
    if (target < 1 || target > 100) continue;
    const missingIndex = secureRandomInt(0, WRONG_NUMBERS_COUNT);
    const initialGrid = values.map((value, index) => index === missingIndex ? null : value);
    const puzzle = { difficulty: "Standard", target, numbers: [...values, ...operators, parenStart], gameKey: "wrong_numbers", initialGrid };
    if (wrongNumbersEncodingValid(puzzle)) return puzzle;
  }
  throw new Error("YANLIŞ SAYILARI BUL bulmacası üretilemedi.");
}

function validateWrongNumbersAnswer(puzzle, answer = {}) {
  if (!wrongNumbersEncodingValid(puzzle)) return false;
  const grid = Array.isArray(answer?.grid) ? answer.grid : [];
  const solution = puzzle.numbers.slice(0, WRONG_NUMBERS_COUNT).map(Number);
  return grid.length === WRONG_NUMBERS_COUNT && grid.every((value, index) => Number.isInteger(Number(value)) && Number(value) === solution[index]);
}

const DIGIT_HUNT_ROWS = 9;
const DIGIT_HUNT_COLS = 9;
const DIGIT_HUNT_CELLS = 81;
const DIGIT_HUNT_TOTAL_TILES = 240;
const DIGIT_HUNT_PER_DIGIT = 48;
const DIGIT_HUNT_FINITE_SPAWNS = DIGIT_HUNT_TOTAL_TILES - DIGIT_HUNT_CELLS;

function digitHuntHash(seed, order) {
  let x = ((Number(seed) | 0) ^ Math.imul((Number(order) + 1) | 0, 0x9E3779B9 | 0)) | 0;
  x ^= x >>> 16; x = Math.imul(x, 0x7FEB352D | 0); x ^= x >>> 15; x = Math.imul(x, 0x846CA68B | 0); x ^= x >>> 16;
  return (x >>> 0) / 4294967296;
}

function digitHuntFiniteSpawnBag(seed, initialBoard) {
  const used = [0,0,0,0,0,0];
  initialBoard.forEach((v) => { if (v != null && Number(v) >= 1 && Number(v) <= 5) used[Number(v)] += 1; });
  const bag = [];
  for (let value = 1; value <= 5; value += 1) for (let i = 0; i < Math.max(0, DIGIT_HUNT_PER_DIGIT - used[value]); i += 1) bag.push(value);
  for (let index = bag.length - 1; index >= 1; index -= 1) {
    const order = bag.length - 1 - index;
    const pick = Math.min(index, Math.floor(digitHuntHash((Number(seed) | 0) ^ (0x51A7C3E1 | 0), order) * (index + 1)));
    [bag[index], bag[pick]] = [bag[pick], bag[index]];
  }
  return bag;
}

function digitHuntSpawnDigit(seed, spawnIndex, initialBoard, unlimitedSpawns) {
  if (unlimitedSpawns) return Math.min(5, Math.floor(digitHuntHash(seed, spawnIndex) * 5) + 1);
  return digitHuntFiniteSpawnBag(seed, initialBoard)[spawnIndex] ?? null;
}

function digitHuntLineCandidates(board, indices, orientationOrder) {
  const result = [], values = indices.map((idx) => board[idx]);
  let start = 0;
  while (start < values.length) {
    if (values[start] == null) { start += 1; continue; }
    let end = start + 1;
    while (end < values.length && values[end] === values[start]) end += 1;
    if (end - start >= 3) {
      // 4/5/... eş taşta tek çözüm adımında yalnız ilk üç taş silinir.
      result.push({ indices: indices.slice(start, start + 3), order: orientationOrder });
    }
    start = end;
  }
  return result;
}

function digitHuntFindFirstRun(board) {
  if (!Array.isArray(board) || board.length !== DIGIT_HUNT_CELLS) return null;
  const candidates = [];
  for (let r = 0; r < DIGIT_HUNT_ROWS; r += 1) candidates.push(...digitHuntLineCandidates(board, Array.from({ length: 9 }, (_, c) => r * 9 + c), 0));
  for (let c = 0; c < DIGIT_HUNT_COLS; c += 1) candidates.push(...digitHuntLineCandidates(board, Array.from({ length: 9 }, (_, r) => r * 9 + c), 2));
  if (!candidates.length) return null;
  candidates.sort((a,b) => Math.min(...a.indices) - Math.min(...b.indices) || a.order - b.order || b.indices.length - a.indices.length);
  return candidates[0].indices;
}

function digitHuntAdjacent(a, b) {
  if (!Number.isInteger(a) || !Number.isInteger(b) || a < 0 || b < 0 || a >= 81 || b >= 81) return false;
  return Math.abs(Math.floor(a/9)-Math.floor(b/9)) + Math.abs((a%9)-(b%9)) === 1;
}

function digitHuntHoleIsReachable(board, target) {
  if (!Number.isInteger(target) || target < 0 || target >= 81 || board[target] != null) return false;
  const row = Math.floor(target / 9), col = target % 9;
  return (row < 8 && board[target + 9] != null) || (col > 0 && board[target - 1] != null) || (col < 8 && board[target + 1] != null);
}

function digitHuntMoveAllowed(board, from, to, requireMatchMode) {
  if (!Number.isInteger(from) || !Number.isInteger(to) || from < 0 || to < 0 || from >= 81 || to >= 81 || from === to || board[from] == null) return false;
  if (requireMatchMode) return board[to] != null && digitHuntAdjacent(from, to);
  const hasHole = board.some((v) => v == null);
  if (!hasHole) return board[to] != null && digitHuntAdjacent(from, to);
  return board[to] != null || digitHuntHoleIsReachable(board, to);
}

function digitHuntCollapseAndRefill(boardRaw, removedIndices, seed, spawnCounterStart, initialBoard, unlimitedSpawns) {
  const removed = new Set(removedIndices);
  const afterRemoval = boardRaw.map((v, i) => removed.has(i) ? null : v);
  const board = Array(81).fill(null);
  let spawnCounter = spawnCounterStart;
  for (let c = 0; c < 9; c += 1) {
    const kept = [];
    for (let r = 8; r >= 0; r -= 1) { const v = afterRemoval[r*9+c]; if (v != null) kept.push(v); }
    let writeRow = 8;
    for (const v of kept) { board[writeRow*9+c] = v; writeRow -= 1; }
    while (writeRow >= 0) {
      const spawned = digitHuntSpawnDigit(seed, spawnCounter, initialBoard, unlimitedSpawns);
      if (spawned == null) break;
      board[writeRow*9+c] = spawned; spawnCounter += 1; writeRow -= 1;
    }
  }
  return { board, spawnCounter };
}

function digitHuntApplyMoveState(state, from, to, seed, initialBoard, unlimitedSpawns, requireMatchMode) {
  if (!digitHuntMoveAllowed(state.board, from, to, requireMatchMode)) return null;
  let board = state.board.slice();
  if (board[to] == null) { board[to] = board[from]; board[from] = null; }
  else [board[from], board[to]] = [board[to], board[from]];
  let run = digitHuntFindFirstRun(board);
  const mustCreateMatch = requireMatchMode || !state.board.some((v) => v == null);
  if (mustCreateMatch && !run) return null;
  let score = Number(state.score || 0), spawnCounter = Number(state.spawnCounter || 0), guard = 0;
  while (run && guard < 200) {
    score = Math.min(MAX_SAFE_SCORE, score + run.length * 2);
    const collapsed = digitHuntCollapseAndRefill(board, run, seed, spawnCounter, initialBoard, unlimitedSpawns);
    board = collapsed.board; spawnCounter = collapsed.spawnCounter;
    run = digitHuntFindFirstRun(board); guard += 1;
  }
  if (guard >= 200) return null;
  return { board, score, spawnCounter };
}

function digitHuntHasLegalMove(board, seed = 1, spawnCounter = 0, initialBoard = board, isInfiniteMode = true) {
  if (!Array.isArray(board) || board.length !== 81) return false;
  if (!isInfiniteMode) {
    if (!board.some((v) => v == null)) {
      // Dolu ızgarada yalnız gerçek üçlü üreten komşu takas geçerlidir.
      for (let i = 0; i < 81; i += 1) {
        const r = Math.floor(i / 9), c = i % 9;
        if (c < 8 && digitHuntApplyMoveState({ board, score: 0, spawnCounter }, i, i + 1, seed, initialBoard, false, false)) return true;
        if (r < 8 && digitHuntApplyMoveState({ board, score: 0, spawnCounter }, i, i + 9, seed, initialBoard, false, false)) return true;
      }
      return false;
    }
    for (let from=0;from<81;from+=1) if (board[from]!=null) for (let to=0;to<81;to+=1) if (digitHuntMoveAllowed(board,from,to,false)) return true;
    return false;
  }
  for (let i = 0; i < 81; i += 1) {
    const r = Math.floor(i / 9), c = i % 9;
    if (c < 8 && digitHuntApplyMoveState({ board, score: 0, spawnCounter }, i, i + 1, seed, initialBoard, true, true)) return true;
    if (r < 8 && digitHuntApplyMoveState({ board, score: 0, spawnCounter }, i, i + 9, seed, initialBoard, true, true)) return true;
  }
  return false;
}

function generateDigitHuntPuzzle() {
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const seed = secureRandomInt(1, 0x7fffffff);
    const extraDigit = secureRandomInt(1, 6);
    const quota = [0,16,16,16,16,16]; quota[extraDigit] += 1;
    const board = [], remaining = quota.slice();
    const createsRunAt = (index, value) => {
      const row = Math.floor(index / 9), col = index % 9;
      if (col >= 2) { const a=board[index-2],b=board[index-1]; if (a===b&&b===value) return true; }
      if (row >= 2) { const a=board[index-18],b=board[index-9]; if (a===b&&b===value) return true; }
      return false;
    };
    let failed = false;
    for (let i=0;i<81;i+=1) {
      const candidates=[];
      for (let v=1;v<=5;v+=1) if (remaining[v]>0 && !createsRunAt(i,v)) for(let k=0;k<remaining[v];k+=1) candidates.push(v);
      if (!candidates.length) { failed=true; break; }
      const value = candidates[secureRandomInt(0,candidates.length)]; board.push(value); remaining[value]-=1;
    }
    if (failed || board.length!==81 || digitHuntFindFirstRun(board)!=null) continue;
    // Aynı tahta sonsuz challenge için target=0'a çevrildiğinden en az bir eski-tip
    // (komşu takas + anında eşleşme) hamlesi de başlangıçta mevcut olmalıdır.
    if (!digitHuntHasLegalMove(board, seed, 0, board, true)) continue;
    const puzzle = { difficulty:"Standard", target:DIGIT_HUNT_TOTAL_TILES, numbers:[seed], gameKey:"digit_hunt", initialGrid:board };
    if (digitHuntEncodingValid(puzzle)) return puzzle;
  }
  throw new Error("RAKAM AVI tahtası üretilemedi.");
}

function digitHuntEncodingValid(puzzle) {
  const seed = Number(puzzle?.numbers?.[0]);
  const board = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  const target = Number(puzzle?.target);
  if (![0,DIGIT_HUNT_TOTAL_TILES].includes(target) || !Number.isInteger(seed) || seed <= 0 || board.length !== 81) return false;
  if (!board.every((v)=>Number.isInteger(Number(v)) && Number(v)>=1 && Number(v)<=5) || digitHuntFindFirstRun(board.map(Number))!=null) return false;
  for (let value=1;value<=5;value+=1) if (board.filter((v)=>Number(v)===value).length > DIGIT_HUNT_PER_DIGIT) return false;
  return true;
}

function replayDigitHunt(puzzle, answer = {}) {
  if (!digitHuntEncodingValid(puzzle)) return null;
  const moves = Array.isArray(answer?.moves) ? answer.moves : [];
  const seed = Number(puzzle.numbers[0]);
  const isInfiniteMode = Number(puzzle.target) === 0;
  const initialBoard = puzzle.initialGrid.map(Number);
  let state = { board: initialBoard.slice(), score: 0, spawnCounter: 0 };
  for (const move of moves) {
    if (!Array.isArray(move) || move.length !== 2) return null;
    const next = digitHuntApplyMoveState(state, Number(move[0]), Number(move[1]), seed, initialBoard, isInfiniteMode, isInfiniteMode);
    if (!next) return null;
    state = next;
  }
  return state;
}

function normalizeDigitHuntCheckpoint(puzzle, checkpointRaw) {
  if (!digitHuntEncodingValid(puzzle)) return null;
  const initialBoard = puzzle.initialGrid.map(Number);
  const isInfiniteMode = Number(puzzle.target) === 0;
  if (!checkpointRaw || typeof checkpointRaw !== "object") {
    return { board: initialBoard.slice(), score: 0, spawnCounter: 0, moveCount: 0 };
  }
  const boardRaw = Array.isArray(checkpointRaw.board) ? checkpointRaw.board : [];
  const board = boardRaw.map((value) => value == null ? null : Number(value));
  const score = safeScoreNumber(checkpointRaw.score, 0);
  const spawnCounter = Number(checkpointRaw.spawnCounter ?? 0);
  const moveCount = Number(checkpointRaw.moveCount ?? 0);
  const spawnLimit = isInfiniteMode ? Number.MAX_SAFE_INTEGER : DIGIT_HUNT_FINITE_SPAWNS;
  if (board.length !== DIGIT_HUNT_CELLS ||
      !board.every((value) => value == null || (Number.isInteger(value) && value >= 1 && value <= 5)) ||
      !Number.isSafeInteger(spawnCounter) || spawnCounter < 0 || spawnCounter > spawnLimit ||
      !Number.isSafeInteger(moveCount) || moveCount < 0) {
    return null;
  }
  return { board, score, spawnCounter, moveCount };
}

function digitHuntInfiniteCheckpointPayload(state) {
  return {
    board: Array.isArray(state?.board) ? state.board.slice() : Array(DIGIT_HUNT_CELLS).fill(null),
    score: safeScoreNumber(state?.score, 0),
    spawnCounter: Math.max(0, Number(state?.spawnCounter || 0)),
    moveCount: Math.max(0, Number(state?.moveCount || 0)),
  };
}

function digitHuntApplyCheckpointMoves(puzzle, checkpointRaw, baseMoveCountValue, movesRaw) {
  if (!digitHuntEncodingValid(puzzle)) return null;
  const seed = Number(puzzle.numbers[0]);
  const initialBoard = puzzle.initialGrid.map(Number);
  const isInfiniteMode = Number(puzzle.target) === 0;
  const moves = Array.isArray(movesRaw) ? movesRaw : [];
  const baseMoveCount = Number(baseMoveCountValue ?? 0);
  if (!Number.isSafeInteger(baseMoveCount) || baseMoveCount < 0) return null;
  if (!moves.every((move) => Array.isArray(move) && move.length === 2 &&
      Number.isInteger(Number(move[0])) && Number(move[0]) >= 0 && Number(move[0]) < DIGIT_HUNT_CELLS &&
      Number.isInteger(Number(move[1])) && Number(move[1]) >= 0 && Number(move[1]) < DIGIT_HUNT_CELLS)) return null;

  let state = normalizeDigitHuntCheckpoint(puzzle, checkpointRaw);
  if (!state || baseMoveCount > state.moveCount) return null;
  const alreadyApplied = Math.max(0, state.moveCount - baseMoveCount);
  if (alreadyApplied >= moves.length) return state;

  for (let index = alreadyApplied; index < moves.length; index += 1) {
    const move = moves[index];
    const next = digitHuntApplyMoveState(
      state, Number(move[0]), Number(move[1]), seed, initialBoard, isInfiniteMode, isInfiniteMode
    );
    if (!next) return null;
    state = { ...next, moveCount: state.moveCount + 1 };
  }
  return state;
}

function digitHuntAnswerMatchesCheckpointState(state, answer = {}) {
  if (!state) return false;
  const board = Array.isArray(answer?.board) ? answer.board : [];
  if (board.length !== DIGIT_HUNT_CELLS || !board.every((value, index) => Number(value) === Number(state.board[index]))) return false;
  const rawScore = Number(answer?.score);
  const score = Number.isFinite(rawScore) && rawScore >= 0 ? safeScoreNumber(rawScore, 0) : -1;
  const spawnCounter = Number(answer?.spawnCounter ?? -1);
  const totalMoveCount = Number(answer?.totalMoveCount ?? -1);
  return score === safeScoreNumber(state.score, 0) &&
    Number.isSafeInteger(spawnCounter) && spawnCounter === Number(state.spawnCounter || 0) &&
    Number.isSafeInteger(totalMoveCount) && totalMoveCount === Number(state.moveCount || 0);
}

function validateDigitHuntAnswer(puzzle, answer = {}) {
  const state = replayDigitHunt(puzzle, answer);
  if (!state) return false;
  return Math.max(0, Math.floor(Number(answer?.score || 0))) === state.score;
}

function digitHuntStateFinishedFiniteRun(puzzle, state) {
  if (Number(puzzle?.target) !== DIGIT_HUNT_TOTAL_TILES || !state) return false;
  if (Number(state.spawnCounter || 0) < DIGIT_HUNT_FINITE_SPAWNS) return false;
  // Her rakamdan toplam 48 taş vardır ve yalnız aynı rakamdan üçlüler silinir.
  // Sonlu oyun, artık hiçbir rakamdan yeni bir üçlü kurulamayacağı (her biri en fazla 2 kaldığı) anda tamamlanır.
  for (let value = 1; value <= 5; value += 1) {
    if (state.board.filter((tile) => Number(tile) === value).length >= 3) return false;
  }
  return true;
}

function digitHuntAnswerFinishedFiniteRun(puzzle, answer = {}) {
  return digitHuntStateFinishedFiniteRun(puzzle, replayDigitHunt(puzzle, answer));
}


// ============================================================================
// SONSUZ MOD: AŞAMAYA GÖRE OYUNA ÖZEL BULMACA ÜRETİMİ
// Bu üreticiler yalnız /game/challenges/start (mode=infinite) tarafından kullanılır.
// İkili oyun / turnuva / 100 kişilik / arkadaşınla oyna eski createPuzzle akışında kalır.
// Her oyun kendi zorluk bantlarını kullanır; bazı oyunlar 20, bazıları 30 veya 40 aşamalık bantlara ayrılır.
// ============================================================================
function infiniteStageBand(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 20) return 0;
  if (stage <= 40) return 1;
  if (stage <= 60) return 2;
  if (stage <= 80) return 3;
  if (stage <= 100) return 4;
  return 5;
}

function randomInclusive(minValue, maxValue) {
  const min = Math.ceil(Number(minValue));
  const max = Math.floor(Number(maxValue));
  if (max < min) throw new Error(`Geçersiz aralık: ${min}..${max}`);
  return secureRandomInt(min, max + 1);
}

function generateInfiniteTargetNumberOperators(stageValue, numberCountValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const operatorCount = Math.max(1, Math.floor(Number(numberCountValue || 2)) - 1);
  const allOps = ["+", "−", "×", "÷"];
  const operators = Array.from({ length: operatorCount }, () => allOps[secureRandomInt(0, allOps.length)]);

  // 41–120: çözümde en az bir çarpma veya bölme olsun.
  if (stage >= 41 && stage <= 120 && !operators.some((op) => op === "×" || op === "÷")) {
    operators[secureRandomInt(0, operators.length)] = secureRandomInt(0, 2) === 0 ? "×" : "÷";
  }

  // 121+: çözümde en az bir çarpma VE en az bir bölme olsun.
  if (stage >= 121) {
    const hasMultiply = operators.includes("×");
    const hasDivide = operators.includes("÷");
    if (!hasMultiply && !hasDivide) {
      const multiplyIndex = secureRandomInt(0, operators.length);
      const divideCandidates = operators.map((_, index) => index).filter((index) => index !== multiplyIndex);
      const divideIndex = divideCandidates[secureRandomInt(0, divideCandidates.length)];
      operators[multiplyIndex] = "×";
      operators[divideIndex] = "÷";
    } else if (!hasMultiply) {
      const candidates = operators.map((op, index) => op !== "÷" ? index : -1).filter((index) => index >= 0);
      const index = candidates.length > 0 ? candidates[secureRandomInt(0, candidates.length)] : 0;
      operators[index] = "×";
    } else if (!hasDivide) {
      const candidates = operators.map((op, index) => op !== "×" ? index : -1).filter((index) => index >= 0);
      const index = candidates.length > 0 ? candidates[secureRandomInt(0, candidates.length)] : operators.length - 1;
      operators[index] = "÷";
    }
  }
  return shuffled(operators);
}

function generateInfiniteTargetNumberPuzzle(difficultyValue, stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = stage <= 40
    ? { count: 3, numberMin: 2, numberMax: 10, targetMin: 0, targetMax: 80 }
    : stage <= 80
      ? { count: 4, numberMin: 2, numberMax: 10, targetMin: 1, targetMax: 200 }
      : stage <= 120
        ? { count: 5, numberMin: 2, numberMax: 10, targetMin: 1, targetMax: 250 }
        : { count: 6, numberMin: 2, numberMax: 10, targetMin: 1, targetMax: 300 };
  for (let attempt = 0; attempt < 30000; attempt += 1) {
    const numbers = shuffled(Array.from({ length: cfg.numberMax - cfg.numberMin + 1 }, (_, index) => cfg.numberMin + index)).slice(0, cfg.count);
    const operators = generateInfiniteTargetNumberOperators(stage, cfg.count);
    const orderedNumbers = shuffled(numbers);
    const result = evaluateExpression(orderedNumbers, operators);
    if (result === null || !Number.isFinite(result)) continue;
    const rounded = Math.round(result);
    if (Math.abs(result - rounded) > 0.0001) continue;
    if (rounded < cfg.targetMin || rounded > cfg.targetMax) continue;
    return {
      gameKey: "target_number",
      difficulty: secureDifficulty(difficultyValue),
      target: rounded,
      numbers: orderedNumbers,
      initialGrid: [],
      infiniteStage: stage,
    };
  }
  throw new Error("Sonsuz Hedef Sayıyı Bul bulmacası üretilemedi.");
}

function infiniteEqualSumConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 40) return { size: 3, minTarget: 12, maxTarget: 20, fixedCount: 4, maxFixedPerLine: 2 };
  if (stage <= 80) return { size: 4, minTarget: 20, maxTarget: 40, fixedCount: 8, maxFixedPerLine: 3 };
  if (stage <= 120) return { size: 5, minTarget: 30, maxTarget: 60, fixedCount: 12, maxFixedPerLine: 4 };
  return { size: 6, minTarget: 40, maxTarget: 80, fixedCount: 11, maxFixedPerLine: 2 };
}

function equalSumInfiniteBaseValues(size, target) {
  const minimum = size * (size + 1) / 2;
  if (target < minimum) return null;
  const extra = target - minimum;
  const quotient = Math.floor(extra / size);
  const remainder = extra % size;
  const values = Array.from({ length: size }, (_, index) => index + 1 + quotient);
  for (let i = size - remainder; i < size; i += 1) {
    if (i >= 0 && i < size) values[i] += 1;
  }
  return shuffled(values);
}

function equalSumInfiniteStepForSize(size) {
  if (size === 3) return 2;
  if (size === 4) return 3;
  if (size === 5) return 2;
  if (size === 6) return 5;
  if (size === 7) return 2;
  return 3; // 8x8
}

function buildInfiniteEqualSumSolution(size, target) {
  const base = equalSumInfiniteBaseValues(size, target);
  if (!base) return null;
  const step = equalSumInfiniteStepForSize(size);
  const grid = Array.from({ length: size }, (_, row) =>
    Array.from({ length: size }, (_, col) => base[(row + step * col) % size])
  );
  const lines = [];
  for (let row = 0; row < size; row += 1) lines.push([...grid[row]]);
  for (let col = 0; col < size; col += 1) lines.push(grid.map((row) => row[col]));
  if (!lines.every((line) => line.reduce((a, b) => a + b, 0) === target && new Set(line).size === size)) return null;
  if (new Set(lines.map((line) => line.join(","))).size !== lines.length) return null;
  return grid.flat();
}

function chooseInfiniteEqualSumFixedIndices(size, fixedCount, maxFixedPerLine) {
  const total = size * size;
  const cap = Math.max(1, Math.min(size - 1, Number(maxFixedPerLine || size - 1)));
  for (let attempt = 0; attempt < 5000; attempt += 1) {
    const rows = Array(size).fill(0);
    const cols = Array(size).fill(0);
    const selected = [];
    for (const index of shuffled(Array.from({ length: total }, (_, i) => i))) {
      const row = Math.floor(index / size), col = index % size;
      if (rows[row] >= cap || cols[col] >= cap) continue;
      selected.push(index); rows[row] += 1; cols[col] += 1;
      if (selected.length === fixedCount) return new Set(selected);
    }
  }
  return null;
}

function generateInfiniteEqualSumPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteEqualSumConfig(stage);
  for (let attempt = 0; attempt < 500; attempt += 1) {
    const target = randomInclusive(cfg.minTarget, cfg.maxTarget);
    const solution = buildInfiniteEqualSumSolution(cfg.size, target);
    if (!solution) continue;
    const fixedCount = cfg.fixedCount;
    const fixed = chooseInfiniteEqualSumFixedIndices(cfg.size, fixedCount, cfg.maxFixedPerLine);
    if (!fixed) continue;
    const initialGrid = solution.map((value, index) => fixed.has(index) ? value : null);
    const numbers = shuffled(solution.filter((_, index) => !fixed.has(index)));
    return { gameKey: "equal_sum", difficulty: "Standard", target, numbers, initialGrid, infiniteStage: stage };
  }
  throw new Error("Sonsuz Eşit Toplam bulmacası üretilemedi.");
}

function validateInfiniteEqualSumAnswer(puzzle, numberSlotsRaw) {
  const stage = Number(puzzle?.infiniteStage || 0);
  const cfg = infiniteEqualSumConfig(stage);
  const size = cfg.size;
  const total = size * size;
  const target = Number(puzzle?.target);
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  const pool = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const slots = Array.isArray(numberSlotsRaw) ? numberSlotsRaw.map(Number) : [];
  if (!Number.isInteger(stage) || stage <= 0 || !Number.isInteger(target) || target < cfg.minTarget || target > cfg.maxTarget) return false;
  if (initialGrid.length !== total || pool.length !== total - cfg.fixedCount || slots.length !== total) return false;
  const fixedRows = Array(size).fill(0), fixedCols = Array(size).fill(0);
  initialGrid.forEach((value, index) => {
    if (value != null) {
      fixedRows[Math.floor(index / size)] += 1;
      fixedCols[index % size] += 1;
    }
  });
  if (initialGrid.filter((v) => v != null).length !== cfg.fixedCount) return false;
  if (fixedRows.some((c) => c > cfg.maxFixedPerLine) || fixedCols.some((c) => c > cfg.maxFixedPerLine)) return false;
  if (!slots.every(Number.isInteger)) return false;
  for (let i = 0; i < total; i += 1) {
    if (initialGrid[i] != null && slots[i] !== Number(initialGrid[i])) return false;
  }
  const expectedMovable = [...pool].sort((a, b) => a - b);
  const actualMovable = slots.filter((_, index) => initialGrid[index] == null).sort((a, b) => a - b);
  if (expectedMovable.length !== actualMovable.length || !expectedMovable.every((v, i) => v === actualMovable[i])) return false;
  const lines = [];
  for (let row = 0; row < size; row += 1) lines.push(slots.slice(row * size, row * size + size));
  for (let col = 0; col < size; col += 1) lines.push(Array.from({ length: size }, (_, row) => slots[row * size + col]));
  if (!lines.every((line) => line.reduce((a, b) => a + b, 0) === target && new Set(line).size === size)) return false;
  return new Set(lines.map((line) => line.join(","))).size === lines.length;
}

function infiniteArithmeticConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 40) return { targetCount: 2, perTarget: 2, valueMin: 2, valueMax: 10, targetMin: 2, targetMax: 7, fixedCount: 2, maxFixedPerTarget: 1 };
  if (stage <= 80) return { targetCount: 3, perTarget: 3, valueMin: 2, valueMax: 34, targetMin: 11, targetMax: 25, fixedCount: 3, maxFixedPerTarget: 1 };
  if (stage <= 120) return { targetCount: 4, perTarget: 4, valueMin: 4, valueMax: 48, targetMin: 16, targetMax: 36, fixedCount: 6, maxFixedPerTarget: 2 };
  return { targetCount: 5, perTarget: 4, valueMin: 6, valueMax: 72, targetMin: 24, targetMax: 54, fixedCount: 7, maxFixedPerTarget: 2 };
}

function makeInfiniteArithmeticGroup(target, count, minValue, maxValue) {
  const values = Array(count).fill(target);
  for (let step = 0; step < 40; step += 1) {
    const a = secureRandomInt(0, count);
    let b = secureRandomInt(0, count);
    if (a === b) b = (b + 1) % count;
    const maxUp = Math.min(maxValue - values[a], values[b] - minValue);
    if (maxUp <= 0) continue;
    const delta = randomInclusive(1, maxUp);
    values[a] += delta;
    values[b] -= delta;
  }
  return shuffled(values);
}

function chooseInfiniteArithmeticFixedIndices(cfg) {
  const selected = [];
  const perGroup = Array(cfg.targetCount).fill(0);
  // Önce gruplara olabildiğince dengeli birer taş dağıt; sonra ikinci tura geç.
  for (let round = 0; round < cfg.maxFixedPerTarget && selected.length < cfg.fixedCount; round += 1) {
    for (const group of shuffled(Array.from({ length: cfg.targetCount }, (_, i) => i))) {
      if (selected.length >= cfg.fixedCount) break;
      if (perGroup[group] >= cfg.maxFixedPerTarget) continue;
      const candidates = Array.from({ length: cfg.perTarget }, (_, local) => group * cfg.perTarget + local)
        .filter((index) => !selected.includes(index));
      if (candidates.length === 0) continue;
      selected.push(candidates[secureRandomInt(0, candidates.length)]);
      perGroup[group] += 1;
    }
  }
  return new Set(selected);
}

function generateInfiniteTotalEqualsPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteArithmeticConfig(stage);
  const targetPool = Array.from({ length: cfg.targetMax - cfg.targetMin + 1 }, (_, i) => i + cfg.targetMin);
  const targets = shuffled(targetPool).slice(0, cfg.targetCount);
  while (targets.length < cfg.targetCount) targets.push(randomInclusive(cfg.targetMin, cfg.targetMax));
  const groups = targets.map((target) => makeInfiniteArithmeticGroup(target, cfg.perTarget, cfg.valueMin, cfg.valueMax));
  const values = groups.flat();
  const fixed = chooseInfiniteArithmeticFixedIndices(cfg);
  const initialGrid = values.map((value, index) => fixed.has(index) ? value : null);
  return {
    gameKey: "total_equals", difficulty: "Standard", target: targets[0],
    numbers: [...targets, ...values], initialGrid, infiniteStage: stage,
  };
}

function validateInfiniteTotalEqualsAnswer(puzzle, answer = {}) {
  const stage = Number(puzzle?.infiniteStage || 0);
  const cfg = infiniteArithmeticConfig(stage);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  const targets = numbers.slice(0, cfg.targetCount);
  const values = numbers.slice(cfg.targetCount);
  const rawSlots = Array.isArray(answer?.slots) ? answer.slots : (Array.isArray(answer?.numberSlots) ? answer.numberSlots : []);
  const slots = rawSlots.map(Number);
  if (!Number.isInteger(stage) || stage <= 0 || targets.length !== cfg.targetCount || values.length !== cfg.targetCount * cfg.perTarget) return false;
  if (initialGrid.length !== values.length || slots.length !== values.length || !slots.every(Number.isInteger)) return false;
  if (!targets.every((v) => Number.isInteger(v) && v >= cfg.targetMin && v <= cfg.targetMax)) return false;
  if (!values.every((v) => Number.isInteger(v) && v >= cfg.valueMin && v <= cfg.valueMax)) return false;
  if (initialGrid.filter((v) => v != null).length !== cfg.fixedCount) return false;
  for (let group = 0; group < cfg.targetCount; group += 1) {
    const fixedInGroup = initialGrid.slice(group * cfg.perTarget, (group + 1) * cfg.perTarget).filter((v) => v != null).length;
    if (fixedInGroup > cfg.maxFixedPerTarget) return false;
  }
  if (integerMultisetKey(slots) !== integerMultisetKey(values)) return false;
  for (let i = 0; i < slots.length; i += 1) if (initialGrid[i] != null && slots[i] !== Number(initialGrid[i])) return false;
  for (let group = 0; group < cfg.targetCount; group += 1) {
    const groupValues = slots.slice(group * cfg.perTarget, (group + 1) * cfg.perTarget);
    if (groupValues.reduce((a, b) => a + b, 0) !== targets[group] * cfg.perTarget) return false;
  }
  return true;
}

const INFINITE_RATIO_BASES_STANDARD = Object.freeze([
  [1,2],[2,3],[1,4],[1,3],[1,5],[2,1],[3,2],[4,1],[3,1],[5,1],
]);
const INFINITE_RATIO_BASES_ADVANCED = Object.freeze([
  [1,2],[2,3],[3,4],[4,5],[5,6],[2,5],[3,5],[1,6],[1,4],[1,3],[1,5],
  [2,1],[3,2],[4,1],[3,1],[5,1],[4,3],[5,4],[6,5],[5,2],[5,3],[6,1],
]);

function infiniteRatioConfig(stageValue) {
  const configs = [
    { pairCount: 2, maxValue: 12, bases: [[1,2],[2,1],[1,3],[3,1]] },
    { pairCount: 3, maxValue: 20, bases: INFINITE_RATIO_BASES_STANDARD },
    { pairCount: 4, maxValue: 30, bases: INFINITE_RATIO_BASES_STANDARD },
    { pairCount: 5, maxValue: 60, bases: INFINITE_RATIO_BASES_STANDARD },
    { pairCount: 6, maxValue: 100, bases: INFINITE_RATIO_BASES_STANDARD },
    { pairCount: 7, maxValue: 500, bases: INFINITE_RATIO_BASES_ADVANCED },
  ];
  return configs[infiniteStageBand(stageValue)];
}

function generateInfiniteRatioPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteRatioConfig(stage);
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const [n, d] = cfg.bases[secureRandomInt(0, cfg.bases.length)];
    const maxMultiplier = Math.floor(cfg.maxValue / Math.max(n, d));
    if (maxMultiplier < cfg.pairCount) continue;
    const multipliers = shuffled(Array.from({ length: maxMultiplier }, (_, i) => i + 1)).slice(0, cfg.pairCount);
    const numbers = multipliers.flatMap((m) => [n * m, d * m]);
    let fixed;
    if (stage <= 20) {
      // 1-20: her oran çiftinde rastgele tam bir sayı hazırdır.
      fixed = new Set(
        Array.from({ length: cfg.pairCount }, (_, pairIndex) =>
          pairIndex * 2 + secureRandomInt(0, 2)
        )
      );
    } else {
      // 21+: eski sonsuz kuralı: toplam hücrelerin yarısının bir eksiği hazırdır.
      // 2*pairCount hücre olduğundan bu sayı pairCount - 1'dir.
      fixed = new Set(
        shuffled(Array.from({ length: cfg.pairCount * 2 }, (_, i) => i))
          .slice(0, Math.max(0, cfg.pairCount - 1))
      );
    }
    const initialGrid = numbers.map((value, index) => fixed.has(index) ? value : null);
    return { gameKey: "ratio_proportion", difficulty: "Standard", target: cfg.pairCount, numbers, initialGrid, infiniteStage: stage };
  }
  throw new Error("Sonsuz Oran Orantı bulmacası üretilemedi.");
}

function validateInfiniteRatioAnswer(puzzle, answer = {}) {
  const stage = Number(puzzle?.infiniteStage || 0);
  const cfg = infiniteRatioConfig(stage);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  const count = cfg.pairCount * 2;
  if (!Number.isInteger(stage) || stage <= 0 || Number(puzzle?.target) !== cfg.pairCount || numbers.length !== count || initialGrid.length !== count || grid.length !== count) return false;
  if (![...numbers, ...grid].every((v) => Number.isInteger(v) && v >= 1 && v <= cfg.maxValue)) return false;
  const fixedIndexes = initialGrid
    .map((value, index) => value != null ? index : -1)
    .filter((value) => value >= 0);
  if (stage <= 20) {
    if (fixedIndexes.length !== cfg.pairCount) return false;
    const fixedPairIndexes = fixedIndexes.map((index) => Math.floor(index / 2));
    if (new Set(fixedPairIndexes).size !== cfg.pairCount) return false;
  } else if (fixedIndexes.length !== Math.max(0, cfg.pairCount - 1)) {
    return false;
  }
  if (integerMultisetKey(grid) !== integerMultisetKey(numbers)) return false;
  for (let i = 0; i < count; i += 1) if (initialGrid[i] != null && grid[i] !== Number(initialGrid[i])) return false;
  const n0 = grid[0], d0 = grid[1];
  if (!(d0 > 0)) return false;
  for (let pair = 0; pair < cfg.pairCount; pair += 1) {
    if (grid[pair * 2] * d0 !== n0 * grid[pair * 2 + 1]) return false;
  }
  const gcd = gcdPositive(n0, d0);
  const baseN = n0 / gcd, baseD = d0 / gcd;
  return cfg.bases.some(([n, d]) => n === baseN && d === baseD);
}

function infiniteTripleBalanceConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 30) return { containers: 2, perContainer: 4, minValue: 1, maxValue: 15 };
  if (stage <= 60) return { containers: 3, perContainer: 5, minValue: 1, maxValue: 20 };
  if (stage <= 90) return { containers: 4, perContainer: 6, minValue: 1, maxValue: 30 };
  if (stage <= 120) return { containers: 5, perContainer: 7, minValue: 1, maxValue: 40 };
  return { containers: 6, perContainer: 8, minValue: 1, maxValue: 50 };
}

function makeBalancedInfiniteValues(count, minValue, maxValue, center) {
  const values = Array(count).fill(center);
  for (let step = 0; step < 50; step += 1) {
    const a = secureRandomInt(0, count);
    let b = secureRandomInt(0, count);
    if (a === b) b = (b + 1) % count;
    const room = Math.min(maxValue - values[a], values[b] - minValue);
    if (room <= 0) continue;
    const delta = randomInclusive(1, room);
    values[a] += delta;
    values[b] -= delta;
  }
  return values;
}

function generateInfiniteTripleBalancePuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteTripleBalanceConfig(stage);
  const center = randomInclusive(Math.max(cfg.minValue, Math.ceil((cfg.minValue + cfg.maxValue) * 0.35)), Math.min(cfg.maxValue, Math.floor((cfg.minValue + cfg.maxValue) * 0.65)));
  const target = center * cfg.perContainer;
  const solved = Array.from({ length: cfg.containers }, () => makeBalancedInfiniteValues(cfg.perContainer, cfg.minValue, cfg.maxValue, center)).flat();
  let numbers = shuffled(solved);
  for (let attempt = 0; attempt < 500; attempt += 1) {
    if (Array.from({ length: cfg.containers }, (_, group) =>
      numbers.slice(group * cfg.perContainer, (group + 1) * cfg.perContainer).reduce((a, b) => a + b, 0)
    ).every((sum) => sum !== target)) break;
    numbers = shuffled(solved);
  }
  return { gameKey: "triple_balance", difficulty: "Standard", target, numbers, initialGrid: [], infiniteStage: stage };
}

function validateInfiniteTripleBalanceAnswer(puzzle, answer = {}) {
  const stage = Number(puzzle?.infiniteStage || 0);
  const cfg = infiniteTripleBalanceConfig(stage);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  const total = cfg.containers * cfg.perContainer;
  if (!Number.isInteger(stage) || stage <= 0 || numbers.length !== total || grid.length !== total) return false;
  if (![...numbers, ...grid].every((v) => Number.isInteger(v) && v >= cfg.minValue && v <= cfg.maxValue)) return false;
  if (integerMultisetKey(grid) !== integerMultisetKey(numbers)) return false;
  return Array.from({ length: cfg.containers }, (_, group) =>
    grid.slice(group * cfg.perContainer, (group + 1) * cfg.perContainer).reduce((a, b) => a + b, 0)
  ).every((sum) => sum === Number(puzzle.target));
}

function infiniteSortConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 30) return { count: 6, operands: 2, resultMin: 1, resultMax: 15, valueMin: 1, valueMax: 30 };
  if (stage <= 60) return { count: 8, operands: 2, resultMin: 10, resultMax: 40, valueMin: 2, valueMax: 30 };
  if (stage <= 90) return { count: 10, operands: 2, resultMin: 20, resultMax: 80, valueMin: 2, valueMax: 50 };
  if (stage <= 120) return { count: 12, operands: 2, resultMin: 30, resultMax: 100, valueMin: 2, valueMax: 40 };
  return { count: 14, operands: 2, resultMin: 40, resultMax: 120, valueMin: 2, valueMax: 50 };
}

function dynamicArithmeticResult(valuesRaw, opsRaw) {
  const values = valuesRaw.map(Number);
  const ops = opsRaw.map(Number);
  if (values.length !== ops.length + 1 || !values.every(Number.isFinite) || !ops.every((op) => Number.isInteger(op) && op >= 0 && op <= 3)) return null;
  const workValues = [values[0]], workOps = [];
  for (let i = 0; i < ops.length; i += 1) {
    const op = ops[i], right = values[i + 1];
    if (op === 2 || op === 3) {
      const left = workValues.pop();
      if (op === 3 && Math.abs(right) < 1e-12) return null;
      workValues.push(op === 2 ? left * right : left / right);
    } else {
      workOps.push(op); workValues.push(right);
    }
  }
  let result = workValues[0];
  for (let i = 0; i < workOps.length; i += 1) result = workOps[i] === 0 ? result + workValues[i + 1] : result - workValues[i + 1];
  return Number.isFinite(result) ? result : null;
}

function generateInfiniteSortTwoOperandExpression(cfg, preferredOp, usedResults) {
  for (let attempt = 0; attempt < 12000; attempt += 1) {
    const op = attempt < 4000 ? preferredOp : secureRandomInt(0, 4);
    const a = randomInclusive(cfg.valueMin, cfg.valueMax);
    const b = randomInclusive(cfg.valueMin, cfg.valueMax);
    const result = dynamicArithmeticResult([a, b], [op]);
    if (!Number.isInteger(result) || result < cfg.resultMin || result > cfg.resultMax || usedResults.has(result)) continue;
    return [a, op, b, result];
  }
  return null;
}

function generateInfiniteSortThreeOperandExpression(patternIndex, cfg, usedResults) {
  for (let attempt = 0; attempt < 15000; attempt += 1) {
    let values, ops;
    const pattern = patternIndex % 4;
    if (pattern === 0) { // × sonra ÷: bölmeyi düzenli olarak oyuna sokar.
      const factor = randomInclusive(2, 10);
      const c = randomInclusive(cfg.valueMin, Math.min(50, cfg.valueMax));
      const b = c * factor;
      if (b > cfg.valueMax) continue;
      const aMin = Math.max(cfg.valueMin, Math.ceil(cfg.resultMin / factor));
      const aMax = Math.min(cfg.valueMax, Math.floor(cfg.resultMax / factor));
      if (aMax < aMin) continue;
      const a = randomInclusive(aMin, aMax);
      values = [a, b, c]; ops = [2, 3];
    } else if (pattern === 1) { // × +
      values = [randomInclusive(8, 45), randomInclusive(8, 45), randomInclusive(cfg.valueMin, cfg.valueMax)]; ops = [2, 0];
    } else if (pattern === 2) { // × -
      values = [randomInclusive(20, 50), randomInclusive(20, 50), randomInclusive(cfg.valueMin, cfg.valueMax)]; ops = [2, 1];
    } else { // + +
      values = [randomInclusive(100, 450), randomInclusive(30, 300), randomInclusive(cfg.valueMin, 250)]; ops = [0, 0];
    }
    if (values.some((v) => v < cfg.valueMin || v > cfg.valueMax)) continue;
    const result = dynamicArithmeticResult(values, ops);
    if (!Number.isInteger(result) || result < cfg.resultMin || result > cfg.resultMax || usedResults.has(result)) continue;
    return [...values.slice(0,1), ops[0], values[1], ops[1], values[2], result];
  }
  return null;
}

function generateInfiniteSortOrderPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteSortConfig(stage);
  const usedResults = new Set();
  const expressions = [];
  for (let index = 0; index < cfg.count; index += 1) {
    const expression = cfg.operands === 2
      ? generateInfiniteSortTwoOperandExpression(cfg, index % 4, usedResults)
      : generateInfiniteSortThreeOperandExpression(index, cfg, usedResults);
    if (!expression) throw new Error("Sonsuz Sırala ifadesi üretilemedi.");
    const result = expression[expression.length - 1];
    usedResults.add(result);
    expressions.push(expression.slice(0, -1));
  }
  return { gameKey: "sort_order", difficulty: "Standard", target: cfg.count, numbers: shuffled(expressions).flat(), initialGrid: [], infiniteStage: stage };
}

function infiniteSortExpressionResult(puzzle, expressionIndex) {
  const cfg = infiniteSortConfig(Number(puzzle?.infiniteStage || 1));
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const stride = cfg.operands === 2 ? 3 : 5;
  const base = expressionIndex * stride;
  if (base + stride > numbers.length) return null;
  if (stride === 3) return dynamicArithmeticResult([numbers[base], numbers[base + 2]], [numbers[base + 1]]);
  return dynamicArithmeticResult([numbers[base], numbers[base + 2], numbers[base + 4]], [numbers[base + 1], numbers[base + 3]]);
}

function validateInfiniteSortOrderAnswer(puzzle, answer = {}) {
  const stage = Number(puzzle?.infiniteStage || 0);
  const cfg = infiniteSortConfig(stage);
  const stride = cfg.operands === 2 ? 3 : 5;
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const order = Array.isArray(answer?.order) ? answer.order.map(Number) : [];
  if (!Number.isInteger(stage) || stage <= 0 || Number(puzzle?.target) !== cfg.count || numbers.length !== cfg.count * stride) return false;
  const results = [];
  const ops = [];
  for (let i = 0; i < cfg.count; i += 1) {
    const base = i * stride;
    const values = stride === 3 ? [numbers[base], numbers[base + 2]] : [numbers[base], numbers[base + 2], numbers[base + 4]];
    const localOps = stride === 3 ? [numbers[base + 1]] : [numbers[base + 1], numbers[base + 3]];
    if (!values.every((v) => Number.isInteger(v) && v >= cfg.valueMin && v <= cfg.valueMax)) return false;
    if (!localOps.every((op) => Number.isInteger(op) && op >= 0 && op <= 3)) return false;
    const result = infiniteSortExpressionResult(puzzle, i);
    if (!Number.isInteger(result) || result < cfg.resultMin || result > cfg.resultMax) return false;
    results.push(result); ops.push(...localOps);
  }
  if (new Set(results).size !== cfg.count) return false;
  if (cfg.operands === 3 && ![0,1,2,3].every((op) => ops.includes(op))) return false;
  if (order.length !== cfg.count || order.some((v) => !Number.isInteger(v) || v < 0 || v >= cfg.count) || new Set(order).size !== cfg.count) return false;
  const orderedResults = order.map((index) => results[index]);
  return orderedResults.every((value, index) => index === 0 || orderedResults[index - 1] < value);
}

function infiniteDualPyramidConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 20) return { layers: 3, bottomMin: 1, bottomMax: 7 };
  if (stage <= 40) return { layers: 4, bottomMin: 1, bottomMax: 10 };
  if (stage <= 60) return { layers: 5, bottomMin: 1, bottomMax: 15 };
  if (stage <= 80) return { layers: 6, bottomMin: 1, bottomMax: 20 };
  if (stage <= 100) return { layers: 7, bottomMin: 1, bottomMax: 25 };
  return { layers: 8, bottomMin: 1, bottomMax: 30 };
}

function buildPyramidDynamic(bottomRaw) {
  const bottom = bottomRaw.map(Number);
  const rows = [bottom];
  for (let size = bottom.length - 1; size >= 1; size -= 1) {
    const lower = rows[0];
    rows.unshift(Array.from({ length: size }, (_, i) => lower[i] + lower[i + 1]));
  }
  return rows.flat();
}

function uniqueRandomValues(count, minValue, maxValue) {
  const pool = Array.from({ length: maxValue - minValue + 1 }, (_, i) => i + minValue);
  if (pool.length >= count) return shuffled(pool).slice(0, count);
  return Array.from({ length: count }, () => randomInclusive(minValue, maxValue));
}

function generateInfiniteDualPyramidPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteDualPyramidConfig(stage);
  const first = buildPyramidDynamic(uniqueRandomValues(cfg.layers, cfg.bottomMin, cfg.bottomMax));
  const second = buildPyramidDynamic(uniqueRandomValues(cfg.layers, cfg.bottomMin, cfg.bottomMax));
  const numbers = [...first, ...second];
  const perPyramid = first.length;
  const fixedPerPyramid = Math.max(1, Math.floor(perPyramid * 0.4));
  const fixed = new Set([
    ...shuffled(Array.from({ length: perPyramid }, (_, i) => i)).slice(0, fixedPerPyramid),
    ...shuffled(Array.from({ length: perPyramid }, (_, i) => i + perPyramid)).slice(0, fixedPerPyramid),
  ]);
  const initialGrid = numbers.map((value, index) => fixed.has(index) ? value : null);
  return { gameKey: "dual_pyramid", difficulty: "Standard", target: numbers.length, numbers, initialGrid, infiniteStage: stage };
}

function validateInfiniteDualPyramidAnswer(puzzle, answer = {}) {
  const stage = Number(puzzle?.infiniteStage || 0);
  const cfg = infiniteDualPyramidConfig(stage);
  const perPyramid = cfg.layers * (cfg.layers + 1) / 2;
  const total = perPyramid * 2;
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  if (!Number.isInteger(stage) || stage <= 0 || numbers.length !== total || initialGrid.length !== total || grid.length !== total) return false;
  if (!grid.every((v, i) => Number.isInteger(v) && v === numbers[i])) return false;
  for (let i = 0; i < total; i += 1) if (initialGrid[i] != null && Number(initialGrid[i]) !== numbers[i]) return false;
  for (let pyramid = 0; pyramid < 2; pyramid += 1) {
    const offset = pyramid * perPyramid;
    const bottomStart = offset + perPyramid - cfg.layers;
    const bottom = numbers.slice(bottomStart, bottomStart + cfg.layers);
    if (bottom.some((v) => v < cfg.bottomMin || v > cfg.bottomMax)) return false;
    for (let row = 0; row < cfg.layers - 1; row += 1) {
      const start = row * (row + 1) / 2;
      const lowerStart = (row + 1) * (row + 2) / 2;
      for (let col = 0; col <= row; col += 1) {
        if (numbers[offset + start + col] !== numbers[offset + lowerStart + col] + numbers[offset + lowerStart + col + 1]) return false;
      }
    }
  }
  return true;
}

function infiniteNextNumberConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 20) return { firstMin: 1, firstMax: 10, xMin: 2, xMax: 2, yMin: 1, yMax: 3, rules: ["multiply_plus","multiply_minus"], variableAllowed: false, parenthesizedMustFixed: true };
  if (stage <= 40) return { firstMin: 1, firstMax: 15, xMin: 2, xMax: 3, yMin: 1, yMax: 5, rules: ["multiply_plus","multiply_minus"], variableAllowed: true, parenthesizedMustFixed: true };
  if (stage <= 60) return { firstMin: 1, firstMax: 20, xMin: 2, xMax: 3, yMin: 1, yMax: 5, rules: ["multiply_plus","multiply_minus","plus_then_multiply","minus_then_multiply"], variableAllowed: true, parenthesizedMustFixed: true, parenthesizedYMax: 2 };
  if (stage <= 80) return { firstMin: 1, firstMax: 25, xMin: 2, xMax: 4, yMin: 1, yMax: 5, rules: ["multiply_plus","multiply_minus","plus_then_multiply","minus_then_multiply"], variableAllowed: true, parenthesizedMustFixed: false };
  if (stage <= 100) return { firstMin: 1, firstMax: 30, xMin: 2, xMax: 5, yMin: 1, yMax: 10, rules: ["multiply_plus","multiply_minus","plus_then_multiply","minus_then_multiply"], variableAllowed: true, parenthesizedMustFixed: false };
  return { firstMin: 1, firstMax: 40, xMin: 2, xMax: 6, yMin: 1, yMax: 10, rules: ["multiply_plus","multiply_minus","plus_then_multiply","minus_then_multiply"], variableAllowed: true, parenthesizedMustFixed: false };
}

function infiniteNextOffsets(cfg, ruleType) {
  const parenthesized = ruleType === "plus_then_multiply" || ruleType === "minus_then_multiply";
  const yMax = parenthesized && cfg.parenthesizedYMax ? cfg.parenthesizedYMax : cfg.yMax;
  const mustFixed = !cfg.variableAllowed || (parenthesized && cfg.parenthesizedMustFixed);
  if (mustFixed || secureRandomInt(0, 2) === 0) {
    const base = randomInclusive(cfg.yMin, yMax);
    return [base, base, base, base];
  }
  // Değişken y de bütün adımlarda tanımlı y aralığında kalır.
  const progressiveBaseMax = Math.floor(yMax / 4);
  if (progressiveBaseMax < cfg.yMin) {
    const base = randomInclusive(cfg.yMin, yMax);
    return [base, base, base, base];
  }
  const base = randomInclusive(cfg.yMin, progressiveBaseMax);
  return secureRandomInt(0, 2) === 0
    ? [base, base * 2, base * 3, base * 4]
    : [base * 4, base * 3, base * 2, base];
}

function generateInfiniteNextNumberPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteNextNumberConfig(stage);
  for (let attempt = 0; attempt < 10000; attempt += 1) {
    const first = randomInclusive(cfg.firstMin, cfg.firstMax);
    const x = randomInclusive(cfg.xMin, cfg.xMax);
    const rule = cfg.rules[secureRandomInt(0, cfg.rules.length)];
    const offsets = infiniteNextOffsets(cfg, rule);
    const sequence = [first];
    for (let i = 0; i < 4; i += 1) {
      const next = nextNumberStep(sequence[sequence.length - 1], x, offsets[i], rule);
      if (!Number.isSafeInteger(next) || next <= 0) break;
      sequence.push(next);
    }
    if (sequence.length !== 5 || new Set(sequence).size !== 5) continue;
    return { gameKey: "next_number", difficulty: "Standard", target: sequence[4], numbers: sequence.slice(0,4), initialGrid: [], infiniteStage: stage };
  }
  throw new Error("Sonsuz Sonraki Sayı bulmacası üretilemedi.");
}

function validateInfiniteNextNumberAnswer(puzzle, answer = {}) {
  const stage = Number(puzzle?.infiniteStage || 0);
  const cfg = infiniteNextNumberConfig(stage);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const target = Number(puzzle?.target);
  const submitted = Number(answer?.nextNumber);
  if (!Number.isInteger(stage) || stage <= 0 || ![3, 4].includes(numbers.length)) return false;
  if (![...numbers, target].every((v) => Number.isSafeInteger(v) && v > 0)) return false;
  if (numbers[0] < cfg.firstMin || numbers[0] > cfg.firstMax) return false;
  return Number.isSafeInteger(submitted) && submitted === target;
}

function infiniteWrongNumbersConfig(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  if (stage <= 20) return { count: 3, valueMin: 1, valueMax: 8, targetMin: 1, targetMax: 100, parenCount: 0 };
  if (stage <= 40) return { count: 4, valueMin: 2, valueMax: 10, targetMin: 1, targetMax: 100, parenCount: 0 };
  if (stage <= 60) return { count: 5, valueMin: 2, valueMax: 10, targetMin: 1, targetMax: 150, parenCount: 0 };
  if (stage <= 80) return { count: 6, valueMin: 2, valueMax: 15, targetMin: 1, targetMax: 200, parenCount: 1, parenResultMin: 2, parenResultMax: 12, connectorValueMax: 5 };
  if (stage <= 100) return { count: 7, valueMin: 2, valueMax: 20, targetMin: 1, targetMax: 200, parenCount: 1, parenResultMin: 2, parenResultMax: 16, connectorValueMax: 7 };
  return { count: 10, valueMin: 2, valueMax: 25, targetMin: 1, targetMax: 250, parenCount: 2, parenResultMin: 2, parenResultMax: 20, connectorValueMax: 9 };
}

function normalizeInfiniteWrongParenStarts(raw) {
  const list = Array.isArray(raw) ? raw : [raw];
  return list.map(Number).filter((value) => Number.isInteger(value) && value >= 0).sort((a, b) => a - b);
}

function evaluateInfiniteWrongNumbers(values, operators, parenStartsRaw) {
  if (!Array.isArray(values) || !Array.isArray(operators) || operators.length !== values.length - 1) return null;
  const parenStarts = normalizeInfiniteWrongParenStarts(parenStartsRaw);
  if (parenStarts.length === 0) return dynamicArithmeticResult(values, operators);
  if (new Set(parenStarts).size !== parenStarts.length) return null;
  if (parenStarts.some((start) => start < 0 || start >= values.length - 1)) return null;
  for (let i = 1; i < parenStarts.length; i += 1) {
    if (parenStarts[i] <= parenStarts[i - 1] + 1) return null;
  }

  const parenSet = new Set(parenStarts);
  const innerByStart = new Map();
  for (const start of parenStarts) {
    const inner = dynamicArithmeticResult([values[start], values[start + 1]], [operators[start]]);
    if (!Number.isFinite(inner)) return null;
    innerByStart.set(start, inner);
  }

  const collapsedValues = [];
  for (let i = 0; i < values.length; i += 1) {
    if (parenSet.has(i)) {
      collapsedValues.push(innerByStart.get(i));
      i += 1;
    } else {
      collapsedValues.push(values[i]);
    }
  }
  const collapsedOps = operators.filter((_, index) => !parenSet.has(index));
  return dynamicArithmeticResult(collapsedValues, collapsedOps);
}

function infiniteWrongParenExternalConnections(start, parenStarts, valueCount) {
  const occupied = new Set();
  for (const p of parenStarts) { occupied.add(p); occupied.add(p + 1); }
  const connections = [];
  const leftExternal = start - 1;
  if (leftExternal >= 0 && !occupied.has(leftExternal)) {
    connections.push({ operatorIndex: start - 1, externalValueIndex: leftExternal });
  }
  const rightExternal = start + 2;
  if (rightExternal < valueCount && !occupied.has(rightExternal)) {
    connections.push({ operatorIndex: start + 1, externalValueIndex: rightExternal });
  }
  return connections;
}

function infiniteWrongParenConnectorIndex(start, parenStarts, valueCount) {
  const connections = infiniteWrongParenExternalConnections(start, parenStarts, valueCount);
  return connections.length === 1 ? connections[0].operatorIndex : -1;
}

function infiniteWrongParenLayoutValid(count, operators, parenStarts, values = null, cfg = null) {
  if (parenStarts.length === 0) return true;
  if (new Set(parenStarts).size !== parenStarts.length) return false;
  if (parenStarts.some((start) => start < 0 || start >= count - 1)) return false;
  for (let i = 1; i < parenStarts.length; i += 1) {
    if (parenStarts[i] <= parenStarts[i - 1] + 1) return false;
  }
  // 5. sayı (index 4) hiçbir zaman parantezin içinde olamaz.
  if (parenStarts.some((start) => start === 3 || start === 4)) return false;
  const externalIndexes = [];
  for (const start of parenStarts) {
    const connections = infiniteWrongParenExternalConnections(start, parenStarts, count);
    if (connections.length !== 1) return false;
    const { operatorIndex: connectorIndex, externalValueIndex } = connections[0];
    const connectorOp = Number(operators[connectorIndex]);
    if (connectorOp !== WRONG_NUMBERS_MULTIPLY && connectorOp !== WRONG_NUMBERS_DIVIDE) return false;
    // Parantezle irtibatlı dış sayı, diğer tarafında ikinci bir ×/÷ zincirine giremez.
    const otherOperatorIndexes = [externalValueIndex - 1, externalValueIndex]
      .filter((index) => index >= 0 && index < operators.length && index !== connectorIndex);
    if (otherOperatorIndexes.some((index) => Number(operators[index]) === WRONG_NUMBERS_MULTIPLY || Number(operators[index]) === WRONG_NUMBERS_DIVIDE)) return false;
    if (Array.isArray(values) && cfg) {
      const inner = dynamicArithmeticResult([Number(values[start]), Number(values[start + 1])], [Number(operators[start])]);
      if (!Number.isInteger(inner) || inner < cfg.parenResultMin || inner > cfg.parenResultMax) return false;
      if (connectorOp === WRONG_NUMBERS_MULTIPLY) {
        const externalValue = Number(values[externalValueIndex]);
        if (!Number.isInteger(externalValue) || externalValue < 2 || externalValue > cfg.connectorValueMax) return false;
      }
    }
    externalIndexes.push(externalValueIndex);
  }
  if (new Set(externalIndexes).size !== externalIndexes.length) return false;
  return true;
}

function generateInfiniteWrongNumbersPuzzle(stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  const cfg = infiniteWrongNumbersConfig(stage);
  for (let attempt = 0; attempt < 100000; attempt += 1) {
    const values = Array.from({ length: cfg.count }, () => randomInclusive(cfg.valueMin, cfg.valueMax));
    const operators = Array.from({ length: cfg.count - 1 }, () => {
      const weighted = [0,0,1,1,2,3];
      return weighted[secureRandomInt(0, weighted.length)];
    });

    let parenStarts = [];
    if (cfg.parenCount > 0) {
      if (cfg.parenCount === 2) {
        parenStarts = [0, cfg.count - 2];
      } else {
        const edgeCandidates = [0, cfg.count - 2]
          .filter((i, pos, arr) => arr.indexOf(i) === pos)
          .filter((i) => i >= 0 && i < cfg.count - 1)
          .filter((i) => !(i === 3 || i === 4));
        if (edgeCandidates.length === 0) continue;
        parenStarts = [edgeCandidates[secureRandomInt(0, edgeCandidates.length)]];
      }

      for (const start of parenStarts) {
        const connections = infiniteWrongParenExternalConnections(start, parenStarts, cfg.count);
        if (connections.length !== 1) { parenStarts = []; break; }
        const { operatorIndex: connectorIndex, externalValueIndex } = connections[0];
        operators[connectorIndex] = secureRandomInt(2, 4); // yalnız × veya ÷
        // Dış sayının diğer tarafı mutlaka + veya − olsun.
        for (const index of [externalValueIndex - 1, externalValueIndex]) {
          if (index >= 0 && index < operators.length && index !== connectorIndex) operators[index] = secureRandomInt(0, 2);
        }
        // Çarpma bağlantısında dış sayı istenen küçük aralıkta olsun.
        if (operators[connectorIndex] === WRONG_NUMBERS_MULTIPLY) {
          values[externalValueIndex] = randomInclusive(2, cfg.connectorValueMax);
        }
      }
      if (parenStarts.length !== cfg.parenCount) continue;
    }

    if (cfg.parenCount > 0 && !infiniteWrongParenLayoutValid(cfg.count, operators, parenStarts, values, cfg)) continue;
    const result = evaluateInfiniteWrongNumbers(values, operators, parenStarts);
    if (!Number.isFinite(result) || Math.abs(result - Math.round(result)) > 1e-8) continue;
    const target = Math.round(result);
    if (target < cfg.targetMin || target > cfg.targetMax) continue;
    const missingIndex = secureRandomInt(0, cfg.count);
    const initialGrid = values.map((value, index) => index === missingIndex ? null : value);
    return {
      gameKey: "wrong_numbers", difficulty: "Standard", target,
      numbers: [...values, ...operators, ...(parenStarts.length ? parenStarts : [-1])], initialGrid, infiniteStage: stage,
    };
  }
  throw new Error("Sonsuz Yanlış Sayıları Bul bulmacası üretilemedi.");
}

function validateInfiniteWrongNumbersAnswer(puzzle, answer = {}) {
  const stage = Number(puzzle?.infiniteStage || 0);
  const cfg = infiniteWrongNumbersConfig(stage);
  const numbers = Array.isArray(puzzle?.numbers) ? puzzle.numbers.map(Number) : [];
  const initialGrid = Array.isArray(puzzle?.initialGrid) ? puzzle.initialGrid : [];
  const storedParenCount = cfg.parenCount > 0 ? cfg.parenCount : 1; // parantezsizde -1 sentinel
  const expectedLength = cfg.count + (cfg.count - 1) + storedParenCount;
  if (!Number.isInteger(stage) || stage <= 0 || numbers.length !== expectedLength || initialGrid.length !== cfg.count) return false;
  const values = numbers.slice(0, cfg.count);
  const operators = numbers.slice(cfg.count, cfg.count + cfg.count - 1);
  const rawParens = numbers.slice(cfg.count + cfg.count - 1);
  const parenStarts = cfg.parenCount > 0 ? rawParens : [];
  if (!values.every((v) => Number.isInteger(v) && v >= cfg.valueMin && v <= cfg.valueMax)) return false;
  if (!operators.every((op) => Number.isInteger(op) && op >= 0 && op <= 3)) return false;
  if (cfg.parenCount === 0 && !(rawParens.length === 1 && rawParens[0] === -1)) return false;
  if (cfg.parenCount > 0 && (parenStarts.length !== cfg.parenCount || !infiniteWrongParenLayoutValid(cfg.count, operators, parenStarts, values, cfg))) return false;
  if (initialGrid.filter((v) => v == null).length !== 1) return false;
  for (let i = 0; i < cfg.count; i += 1) if (initialGrid[i] != null && Number(initialGrid[i]) !== values[i]) return false;
  const result = evaluateInfiniteWrongNumbers(values, operators, parenStarts);
  if (!Number.isFinite(result) || Math.abs(result - Number(puzzle.target)) > 1e-8 || result < cfg.targetMin || result > cfg.targetMax) return false;
  const grid = Array.isArray(answer?.grid) ? answer.grid.map(Number) : [];
  return grid.length === cfg.count && grid.every((value, index) => Number.isInteger(value) && value === values[index]);
}

// Animal value: stage, symbol IDs, then n rows of n coefficients + total. No answer is sent.
const ANIMAL_VALUE_SYMBOL_COUNT = 119;
const ANIMAL_VALUE_SYMBOL_GROUPS = Object.freeze([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 41, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 13, 13, 90, 91, 13, 14, 3, 15, 16, 17, 17, 10, 10, 10, 10, 38, 24, 41, 41, 41, 16, 109, 18, 13, 14, 113, 114, 115, 116, 117, 118]);
function animalValueConfig(stage) {
  const range = (max) => Array.from({length:max}, (_, i) => i + 1);
  if (stage >= 1 && stage <= 20) return {n:2, max:5, values:range(9)};
  if (stage === 0 || stage <= 40) return {n:3, max:5, values:[...range(9),10,20,30,40]};
  if (stage <= 60) return {n:3, max:7, values:[...range(9),10,20,30,40,50,60,70,80]};
  if (stage <= 80) return {n:3, max:10, values:range(50)};
  if (stage <= 100) return {n:3, max:15, values:range(70)};
  if (stage <= 120) return {n:3, max:20, values:range(100)};
  return {n:3, max:40, values:range(150)};
}
function generateAnimalValuePuzzle(stage = 0) {
  const cfg = animalValueConfig(stage);
  const n = cfg.n;
  const ids = [];
  const usedGroups = new Set();
  for (const id of shuffled(Array.from({length:ANIMAL_VALUE_SYMBOL_COUNT}, (_, i) => i))) {
    if (usedGroups.has(ANIMAL_VALUE_SYMBOL_GROUPS[id])) continue;
    ids.push(id);
    usedGroups.add(ANIMAL_VALUE_SYMBOL_GROUPS[id]);
    if (ids.length === n) break;
  }
  const values = Array.from({length:n}, () => cfg.values[secureRandomInt(0,cfg.values.length)]);
  const base = Array.from({length:n}, () => secureRandomInt(1,cfg.max+1));
  // n-1 distinct single-coordinate differences + a nonzero remaining coefficient => full rank.
  const changed = shuffled(Array.from({length:n}, (_, i) => i)).slice(0,n-1);
  const rows = [base, ...changed.map(col => {
    const row = base.slice();
    const alternatives = Array.from({length:cfg.max}, (_,i)=>i+1).filter(x=>x!==base[col]);
    row[col] = alternatives[secureRandomInt(0, alternatives.length)];
    return row;
  })];
  const equations = shuffled(rows).flatMap(row => [...row, row.reduce((sum, x, i)=>sum+x*values[i],0)]);
  return {gameKey:"animal_value", difficulty:"Standard", target:n, numbers:[stage,...ids,...equations], initialGrid:[], ...(stage>0?{infiniteStage:stage}:{})};
}
function animalValueDet(m) {
  if (m.length===2) return m[0][0]*m[1][1]-m[0][1]*m[1][0];
  return m[0][0]*(m[1][1]*m[2][2]-m[1][2]*m[2][1])-m[0][1]*(m[1][0]*m[2][2]-m[1][2]*m[2][0])+m[0][2]*(m[1][0]*m[2][1]-m[1][1]*m[2][0]);
}
function validateAnimalValueAnswer(puzzle, answer = {}) {
  const numbers = puzzle?.numbers;
  if (!Array.isArray(numbers) || !numbers.every(Number.isSafeInteger) || numbers[0]<0) return false;
  const stage = numbers[0];
  if (stage !== Number(puzzle.infiniteStage || 0)) return false;
  const cfg = animalValueConfig(stage), n=cfg.n;
  if (puzzle.target!==n || numbers.length!==1+n+n*(n+1)) return false;
  const ids=numbers.slice(1,1+n);
  if (new Set(ids).size!==n || ids.some(id=>id<0 || id>=ANIMAL_VALUE_SYMBOL_COUNT)) return false;
  if (new Set(ids.map(id=>ANIMAL_VALUE_SYMBOL_GROUPS[id])).size!==n) return false;
  const grid=answer.grid;
  if (!Array.isArray(grid) || grid.length!==n || !grid.every(v=>Number.isSafeInteger(v) && cfg.values.includes(v))) return false;
  const matrix=[];
  for(let i=0;i<n;i++) {
    const row=numbers.slice(1+n+i*(n+1),1+n+(i+1)*(n+1));
    const coefficients=row.slice(0,n);
    if (coefficients.some(x=>x<1||x>cfg.max) || coefficients.reduce((sum,x,j)=>sum+x*grid[j],0)!==row[n]) return false;
    matrix.push(coefficients);
  }
  const singleChanges = new Set();
  for(let a=0;a<n;a++) for(let b=a+1;b<n;b++) {
    const diff=matrix[a].map((v,i)=>v===matrix[b][i]?-1:i).filter(i=>i>=0);
    if(diff.length===1) singleChanges.add(diff[0]);
  }
  return singleChanges.size>=n-1 && animalValueDet(matrix)!==0;
}

// İşlemleri Eşleştir: numbers = [stage, a, op, b, ..., shuffled result values].
function operationMatchConfig(stage) {
  if (stage === 0) return [10,50,120];
  if (stage <= 20) return [6,10,50];
  if (stage <= 40) return [8,50,120];
  if (stage <= 60) return [10,20,200];
  if (stage <= 80) return [12,30,400];
  if (stage <= 100) return [14,40,600];
  if (stage <= 120) return [16,50,1000];
  return [18,100,2000];
}
function operationMatchResult(a, op, b, max, productCap) {
  if (![a,op,b].every(Number.isSafeInteger) || a<2 || b<2 || a>max || b>max) return null;
  switch(op) {
    case 0: return a+b;
    case 1: return a>=b ? a-b : null;
    case 2: return a*b<=productCap ? a*b : null;
    case 3: return a%b===0 ? a/b : null;
    default: return null;
  }
}
function generateOperationMatchPuzzle(stage=0) {
  const [n,max,cap]=operationMatchConfig(stage);
  const pools=Array.from({length:4},()=>[]);
  for(let a=2;a<=max;a++) for(let b=2;b<=max;b++) for(let op=0;op<4;op++) {
    const value=operationMatchResult(a,op,b,max,cap);
    if(value!==null) pools[op].push([a,op,b,value]);
  }
  // Her işlem en az bir kez bulunur; kalan kartlarda işlem türü rastgele.
  const rows=[], used=new Set();
  for(const op of [...shuffled([0,1,2,3]), ...Array.from({length:n-4},()=>secureRandomInt(0,4))]) {
    let options=pools[op].filter(row=>!used.has(row[3]));
    if(!options.length) options=pools.flat().filter(row=>!used.has(row[3]));
    const row=options[secureRandomInt(0,options.length)];
    used.add(row[3]); rows.push(row);
  }
  const ordered=shuffled(rows), values=ordered.map(r=>r[3]);
  let results=shuffled(values.slice());
  if(results.every((v,i)=>v===values[i])) results.push(results.shift());
  return {gameKey:"operation_match",difficulty:"Standard",target:n,numbers:[stage,...ordered.flatMap(r=>r.slice(0,3)),...results],initialGrid:[],...(stage>0?{infiniteStage:stage}:{})};
}
function validateOperationMatchAnswer(puzzle, answer={}) {
  const data=puzzle?.numbers, n=puzzle?.target;
  if(!Array.isArray(data)||!data.every(Number.isSafeInteger)||!Array.isArray(puzzle.initialGrid)||puzzle.initialGrid.length!==0) return false;
  const stage=data[0]; if(stage<0||stage!==(puzzle.infiniteStage||0)) return false;
  const [count,max,cap]=operationMatchConfig(stage);
  if(n!==count||data.length!==1+4*n) return false;
  const values=[], ops=new Set();
  for(let i=0;i<n;i++) {
    const [a,op,b]=data.slice(1+3*i,4+3*i), val=operationMatchResult(a,op,b,max,cap);
    if(val===null) return false;
    values.push(val); ops.add(op);
  }
  const results=data.slice(1+3*n), grid=answer.grid;
  return ops.size===4 && new Set(values).size===n && new Set(results).size===n && results.every(v=>values.includes(v)) &&
    Array.isArray(grid)&&grid.length===n&&grid.every((v,i)=>Number.isSafeInteger(v)&&v===values[i]);
}

const SETS_FALLBACKS = [[0, 0, 5, 6, 4, 0, 3, 6, 5, 7, 2, 4, 3, 5, 0, 2, 5, 3, 4, 2, 2, 1, 4, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 2, 0, 2, 1, 0, 0, 1, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [4, 0, 2, 5, 7, 4, 0, 0, 4, 3, 2, 0, 1, 0, 2, 0, 0, 0, 1, 4, 1, 1, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [2, 4, 6, 14, 8, 1, 0, 2, 2, 4, 8, 8, 9, 4, 9, 8, 3, 12, 0, 13, 5, 0, 7, 14, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [9, 9, 16, 29, 24, 20, 2, 27, 16, 13, 24, 27, 18, 8, 0, 23, 6, 8, 14, 0, 5, 6, 3, 22, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [45, 42, 51, 27, 28, 24, 15, 23, 52, 34, 0, 7, 25, 49, 60, 3, 40, 32, 33, 33, 29, 22, 62, 55, 15, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [18, 44, 63, 55, 62, 41, 29, 45, 8, 28, 19, 2, 59, 46, 34, 56, 63, 47, 61, 21, 6, 15, 37, 18, 57, 39, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [37, 18, 15, 58, 54, 61, 59, 63, 62, 29, 61, 57, 62, 50, 7, 25, 19, 42, 7, 46, 29, 36, 47, 43, 22, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]];
// Kümeler: üyelik maskeleri (36 eleman), sabit slot biçimi ve sunucu doğrulaması.
function setsConfig(stage) {
  if (stage === 0) return [3,8,12,2,7,1,4];
  if (stage <= 20) return [2,4,6,1,3,1,3];
  if (stage <= 40) return [3,6,8,2,5,1,4];
  if (stage <= 60) return [4,8,10,2,7,0,2];
  if (stage <= 80) return [5,10,12,2,8,0,2];
  if (stage <= 100) return [6,12,14,2,10,0,2];
  if (stage <= 120) return [6,14,16,2,12,0,2];
  return [6,16,18,2,13,0,3];
}
function setsMembershipValid(masks, cfg) {
  const [n,lo,hi,pLo,pHi,tLo,tHi] = cfg, all=(1<<n)-1;
  if(masks.length!==36 || !masks.every(m=>Number.isSafeInteger(m)&&m>=0&&m<=all)) return false;
  if(masks.slice(0,26).some(Boolean)&&masks.slice(26).some(Boolean)) return false;
  const total=masks.filter(m=>m===all).length;
  if(total<tLo||total>tHi) return false;
  for(let i=0;i<n;i++) {
    const size=masks.filter(m=>m&(1<<i)).length;
    if(size<lo||size>hi) return false;
    for(let j=i+1;j<n;j++) {
      const pair=(1<<i)|(1<<j), common=masks.filter(m=>(m&pair)===pair).length;
      if(common<pLo||common>pHi||(n===3&&common<=total)) return false;
    }
  }
  return true;
}
function setsAnswerIds(masks,ops) {
  // Explicit intersection groups, then their union. Same as the displayed parentheses.
  const sets=Array.from({length:ops.length+1},(_,i)=>new Set(masks.flatMap((mask,id)=>(mask&(1<<i))?[id]:[])));
  let group=sets[0]; const result=new Set();
  for(let i=0;i<ops.length;i++) {
    if(ops[i]===0) group=new Set([...group].filter(id=>sets[i+1].has(id)));
    else { for(const id of group) result.add(id); group=sets[i+1]; }
  }
  for(const id of group) result.add(id);
  return [...result].sort((a,b)=>a-b);
}
function setsDecode(puzzle) {
  const data=puzzle?.numbers;
  if(puzzle?.target!==36||!Array.isArray(data)||!data.every(Number.isSafeInteger)||!Array.isArray(puzzle.initialGrid)||puzzle.initialGrid.length!==0) return null;
  const stage=data[0]; if(stage<0||(puzzle.infiniteStage!=null && stage!==puzzle.infiniteStage)) return null;
  const cfg=setsConfig(stage), n=cfg[0];
  if(data.length!==36+2*n) return null;
  const names=data.slice(1,1+n), ops=data.slice(1+n,2*n), masks=data.slice(2*n);
  if(new Set(names).size!==n||!names.every(x=>x>=0&&x<26)||!ops.every(x=>x===0||x===1)) return null;
  if(n===2&&ops[0]!==0||n===3&&ops.every(x=>x===1)||n>=4&&new Set(ops).size!==2) return null;
  if(!setsMembershipValid(masks,cfg)) return null;
  const ids=setsAnswerIds(masks,ops); return ids.length?{ids,masks,ops,names}:null;
}
function generateSetsPuzzle(stage=0) {
  const cfg=setsConfig(stage), [n,lo,hi]=cfg;
  // 0..25: a-z, 26..35: 0-9. Rakam evreni yalnız yeterli boyutlarda kullanılır.
  let masks=null;
  const digits=n<=3&&secureRandomInt(0,4)===0;
  for(let trial=0;trial<5000;trial++) {
    const useDigits=digits&&trial<500;
    const m=Array(36).fill(0), domain=Array.from({length:useDigits?10:26},(_,i)=>useDigits?i+26:i);
    for(let i=0;i<n;i++) for(const id of shuffled(domain.slice()).slice(0,secureRandomInt(lo,Math.min(hi,domain.length)+1))) m[id]|=1<<i;
    if(setsMembershipValid(m,cfg)) {masks=m;break;}
  }
  if(!masks) {
    // Doğrulanmış üyelik şablonları; harfleri ve küme sırasını karıştırarak çeşitlendirilir.
    const fallback=SETS_FALLBACKS[stage===0?0:stage<=20?1:stage<=40?2:stage<=60?3:stage<=80?4:stage<=100?5:stage<=120?6:7];
    const permutation=shuffled(Array.from({length:n},(_,i)=>i));
    masks=shuffled(fallback.slice(0,26)).map(m=>permutation.reduce((v,old,i)=>v|(((m>>old)&1)<<i),0)).concat(Array(10).fill(0));
    if(!setsMembershipValid(masks,cfg)) throw new Error("Küme şablonu geçersiz");
  }
  const names=shuffled(Array.from({length:26},(_,i)=>i)).slice(0,n);
  const choices=n===2?[[0]]:n===3?[[0,0],[0,1],[1,0]]:Array.from({length:(1<<(n-1))-2},(_,i)=>Array.from({length:n-1},(_,j)=>((i+1)>>j)&1));
  const ops=shuffled(choices).find(o=>setsAnswerIds(masks,o).length>0);
  return {gameKey:"sets",difficulty:"Standard",target:36,numbers:[stage,...names,...ops,...masks],initialGrid:[],...(stage>0?{infiniteStage:stage}:{})};
}
function validateSetsAnswer(puzzle,answer={}) {
  const q=setsDecode(puzzle), grid=answer?.grid, selected=answer?.selectedIds;
  if(!q || !Array.isArray(grid) || grid.length!==36) return false;
  // Legacy grid format is preserved. New clients also send the actual selected set.
  const expected=new Set(q.ids);
  for(let i=0;i<36;i++) if(expected.has(i)?grid[i]!==i:grid[i]!==null) return false;
  if(selected!==undefined) {
    if(!Array.isArray(selected)||selected.length!==expected.size||new Set(selected).size!==selected.length||!selected.every(id=>Number.isSafeInteger(id)&&expected.has(id))) return false;
  }
  return true;
}

// Dört yeni oyun: aynı oyun motoru, ayrı puzzle/cevap kodlaması.
function fourGame(key) { return ['coordinate_route','fixed_chain','water_balance','speed_race','shape_logic','number_machine','zero_balance','peak_route','total_profit','password_hunt','prime_balloons','train_load','gear_balance','pipe_flow','circuit_resistance','rectangle_fit','team_ranking','knot_solver','mine_field','star_constellation','clock_math','solution_bottles', 'compass_turn', 'zero_rows', 'barter_chain', 'fuel_route', 'symmetry_sum', 'gem_regions','nearest_square','strip_slide','target_range','cross_sum','balance_bar','digit_shift','degree_links','remainder_hunt','elevator_route','operation_order','slitherlink','kenken','binairo','battery_fill','kakuro','masyu','hidato_arrow','factor_blocks','slant'].includes(key); }
function fourRand(a,b) { return secureRandomInt(a,b+1); }
function fourPuzzle(key,stage,target,numbers) { return {gameKey:key,difficulty:'Standard',target,numbers:[stage,...numbers],initialGrid:[],...(stage>0?{infiniteStage:stage}:{})}; }
function fourBand(s) { return s===0?1:Math.min(6,Math.floor((s-1)/20)); }
function coordinatePuzzle(s=0) {
  const count=[4,6,8,10,12,12,16][fourBand(s)];
  for (;;) {
    const x=fourRand(-12,12),y=fourRand(-12,12); let a=x,b=y; const steps=[];
    for(let i=0;i<count;i++) {
      const moves=[]; for(let d=0;d<4;d++)for(let k=1;k<=8;k++) {
        const u=a+[1,0,-1,0][d]*k,v=b+[0,1,0,-1][d]*k;
        if(Math.abs(u)<=15&&Math.abs(v)<=15)moves.push([d,k,u,v]);
      }
      const [d,k,u,v]=moves[fourRand(0,moves.length-1)];steps.push(d,k);a=u;b=v;
    }
    if((a!==x||b!==y)&&new Set(steps.filter((_,i)=>i%2===0)).size>=2)return fourPuzzle('coordinate_route',s,2,[x+15,y+15,...steps]);
  }
}
const fourOps=['+','−','×','÷'];
function chainValue(values,ops) {
  if(values.length!==ops.length+1 || ops.some((op,i)=>op===3&&values[i]===values[i+1]))return null;
  return evaluateExpression(values,ops.map(o=>fourOps[o]));
}
function chainPuzzle(s=0) {
  const b=fourBand(s),count=[4,5,5,6,7,8,8][b],cap=[240,240,300,450,600,1000,1000][b];
  for(;;){
    const values=Array.from({length:count},()=>fourRand(2,9)),ops=Array.from({length:count-1},()=>fourRand(0,3));
    if(b===0&&(!ops.includes(0)||!ops.includes(1)))continue;
    if(new Set(ops).size<2)continue;
    const result=chainValue(values,ops);if(result===null||Math.abs(result-Math.round(result))>1e-7||result<1||result>cap)continue;
    return fourPuzzle('fixed_chain',s,Math.round(result),[count,...ops,...shuffled(values)]);
  }
}
function waterPuzzle(s=0) {
  const b=fourBand(s),n=[2,3,4,5,6,7,8][b],max=[10,20,30,40,50,60,100][b],lo=[20,40,60,80,100,120,200][b],hi=[50,200,300,400,500,600,1000][b];
  for(;;){
    const fill=fourRand(0,1),inCount=fourRand(1,n-1),rates=shuffled(Array.from({length:n},(_,i)=>fourRand(2,max)*(i<inCount?1:-1))),net=rates.reduce((a,v)=>a+v,0);
    if(net===0||(net>0)!==Boolean(fill))continue;
    const minT=Math.ceil(lo/Math.abs(net)),maxT=Math.floor(hi/Math.abs(net)); if(minT>maxT)continue;
    const capacity=fourRand(minT,maxT)*Math.abs(net);
    return fourPuzzle('water_balance',s,1,[fill,capacity,...rates.map(r=>r+100)]);
  }
}
const speedPlanCache = new Map();
function speedPuzzle(s=0) {
  const b=fourBand(s),n=[2,2,4,5,6,7,8][b],max=[40,100,100,150,200,250,300][b],min=b===1?40:10,cap=[10,50,80,100,150,200,300][b];
  // Bağımsız iki olasılık: tüm hızlar 10'un katı, tüm cevaplar 5'in katı.
  // Diğer dalda hiçbir hız/cevap ilgili kat değildir; gerçek oran %75/%50 kalır.
  const chance=s===0||s<=120?75:50;
  const roundSpeeds=fourRand(1,100)<=chance,roundAnswers=fourRand(1,100)<=chance;
  const choose=values=>values[fourRand(0,values.length-1)];
  const range=(lo,hi)=>Array.from({length:hi-lo+1},(_,i)=>lo+i);
  let speeds,positions,pairs,meet=0;
  if(n===2){
    meet=b===0?1:fourRand(0,1);
    const eligible=range(min,max).filter(v=>(v%10===0)===roundSpeeds);
    const a=choose(eligible),c=choose(meet?eligible:eligible.filter(v=>v!==a));
    const time=choose(range(2,cap).filter(v=>(v%5===0)===roundAnswers));
    speeds=meet?[a,c]:[Math.min(a,c),Math.max(a,c)];positions=[0,(meet?a+c:Math.abs(a-c))*time];pairs=[[1,0]];
  }else{
    // Aritmetik hız dizisi: v_i=base+d*i. Uygun başlangıç ve farkları
    // seçerek bütün araçların aynı yuvarlaklık kuralını sağlaması garantilenir.
    const planKey=`${b}:${roundSpeeds}`;
    let plans=speedPlanCache.get(planKey);
    if(!plans){
      plans=[];
      for(let d=1;d<=Math.floor((max-min)/(n-1));d++){
        for(let base=min;base<=max-d*(n-1);base++){
          if(Array.from({length:n},(_,i)=>base+d*i).every(v=>(v%10===0)===roundSpeeds))plans.push([base,d]);
        }
      }
      speedPlanCache.set(planKey,plans);
    }
    const [base,d]=choose(plans);
    // x_i=d*(t*i+k*i²) => her i>j için yetişme süresi t+k*(i+j).
    // k 5'in katı olursa tüm sorular aynı mod 5 sınıfındadır.
    const k=choose(range(1,Math.floor((cap-5)/(2*n-3))).filter(v=>v%5===0));
    const t=choose(range(2,cap-k*(2*n-3)).filter(v=>(v%5===0)===roundAnswers));
    speeds=Array.from({length:n},(_,i)=>base+d*i);positions=Array.from({length:n},(_,i)=>d*(t*i+k*i*i));
    const all=[];for(let i=1;i<n;i++)for(let j=0;j<i;j++)all.push([i,j]);pairs=shuffled(all).slice(0,n===4?3:n);
  }
  return fourPuzzle('speed_race',s,pairs.length,[meet,n,...speeds.flatMap((v,i)=>[v,positions[i],fourRand(0,3)]),...pairs.flat()]);
}
function validateFourAnswer(p,a) {
  const g=a?.grid,n=p?.numbers;if(!Array.isArray(g)||!g.every(Number.isSafeInteger)||!Array.isArray(n))return false;
  switch(p.gameKey){
    case 'coordinate_route': {let x=n[1],y=n[2];for(let i=3;i<n.length;i+=2){x+=[1,0,-1,0][n[i]]*n[i+1];y+=[0,1,0,-1][n[i]]*n[i+1];}return g.length===2&&g[0]===x&&g[1]===y;}
    case 'fixed_chain': {const c=n[1],ops=n.slice(2,c+1),pool=n.slice(c+1);if(g.length!==c||new Set(g).size!==c||g.some(i=>i<0||i>=c))return false;const v=chainValue(g.map(i=>pool[i]),ops);return v!==null&&Math.abs(v-p.target)<1e-7;}
    case 'water_balance': {const net=n.slice(3).reduce((a,v)=>a+v-100,0);return g.length===1&&g[0]>0&&g[0]*Math.abs(net)===n[2];}
    case 'speed_race': {const count=n[2],start=3+count*3;if(g.length!==p.target)return false;return g.every((v,i)=>{const a=n[start+2*i],b=n[start+2*i+1],sa=n[3+a*3],sb=n[3+b*3],dist=n[4+a*3]-n[4+b*3];return v>=2&&v*(n[1]?sa+sb:sa-sb)===dist;});}
  }return false;
}

// Şekil Mantığı, Sayı Makinesi, Sıfır Dengesi, Zirve Rotası.
// Soru verisi çözüm anahtarı taşımaz; cevaplar her seferinde hesaplanır.
function logicMod(a,n){return ((a%n)+n)%n;}
function logicBits(m){let v=0;while(m){v+=m&1;m>>>=1;}return v;}
function logicShape(kind,sectors,mask){return kind*4096+sectors*256+mask;}
function logicDecode(code){return [Math.floor(code/4096),Math.floor(code/256)%16,code%256];}
function logicShapeValid(code){if(!Number.isInteger(code)||code<0)return false;const [k,n,m]=logicDecode(code);return k>=0&&k<=6&&(k===3?n>=3&&n<=6:n===[3,4,5,0,4,6,8][k])&&m<(1<<n);}
function logicMakeShape(k){const n=k===3?fourRand(3,6):[3,4,5,0,4,6,8][k];return logicShape(k,n,0);}
function logicCap(s){return s>120?8:s>100?6:s>80?5:3;}
function logicRules(s,type,group){const r=[];if(type===1||group===0){for(let d=1;d<=3;d++){r.push([0,d,0],[0,-d,0]);}for(let d=type===1?2:1;d<=(type===1?4:3);d++){r.push([1,1,d]);if(type===2)r.push([1,1,-d]);}for(let a=2;a<= (type===1?logicCap(s):3);a++)r.push([1,a,0]);}if(type===1){for(let a=2;a<=logicCap(s);a++)for(let b=1;b<=Math.min(a===2&&s<=80?2:a-1,s<=80?2:7);b++)r.push([1,a,b],[1,a,-b]);}else if(group===1){r.push([1,2,1],[1,2,-1],[1,3,2],[1,3,-2]);}return r;}
function logicApply(code,rule){const [k,n,m]=logicDecode(code),[t,a,b]=rule,limit=(1<<n)-1;if(t===0){const d=logicMod(a,n);return logicShape(k,n,((m<<d)|(m>>(n-d)))&limit);}return logicShape(k,n,(1<<logicMod(a*logicBits(m)+b,n))-1);}
function logicPredict(seq,s,type,group){const out=new Set();for(const rule of logicRules(s,type,group)){if(seq.slice(1).every((x,i)=>logicApply(seq[i],rule)===x))out.add(logicApply(seq.at(-1),rule));}return out.size===1?[...out][0]:null;}
function logicAnswer(n){const [s,type,count,period,group]=n;const items=n.slice(5,5+count*2),options=n.slice(5+count*2);if(options.length!==5||new Set(options).size!==5||!options.every(logicShapeValid))return -1;let answer;if(type===3){const [k,m]=logicDecode(items[0]);let sum=0;for(let i=0;i<items.length;i+=2)sum+=logicBits(logicDecode(items[i])[2])*(items[i+1]-10);answer=logicShape(k,m,(1<<logicMod(sum,m))-1);}else{const seq=items.filter((_,i)=>i%2===0).filter((_,i)=>i%period===count%period);answer=logicPredict(seq,s,type,group);}return options.indexOf(answer);}
function logicPuzzle(s=0){const type=s>0&&s<=60?(s<=20?1:s<=40?3:2):fourRand(1,3);const group=type===2?(fourRand(1,100)<=70?0:1):0;
  for(;;){let shapes,items=[],answer,count,period=1;
    if(type===3){count=s>120?9:s>100?7:s>80?5:3;const cap=s>120?10:s>100?6:s>80?4:3;const base=logicMakeShape(fourRand(0,6)),[k,n]=logicDecode(base);shapes=[base];let sum=0,has=false;for(let i=0;i<count;i++){const v=fourRand(0,n-1),c=fourRand(1,cap)*(i&&fourRand(0,1)?-1:1);has||=Math.abs(c)>1;items.push(logicShape(k,n,(1<<v)-1),c+10);sum+=v*c;}if(!has||new Set(items.filter((_,i)=>i%2===0)).size<3)continue;answer=logicShape(k,n,(1<<logicMod(sum,n))-1);
    }else{period=type===1?1:s>120?6:s>100?5:s>80?4:fourRand(2,3);count=type===1?3:period===2?fourRand(7,8)-1:period===3?fourRand(10,12)-1:period===4?fourRand(13,15)-1:period===5?fourRand(16,19)-1:fourRand(19,23)-1;
      shapes=shuffled([0,1,2,3,4,5,6]).slice(0,period).map(logicMakeShape);let ok=true;const seqs=[];
      for(let j=0;j<period;j++){const [k,n]=logicDecode(shapes[j]),rules=logicRules(s,type,group),choices=[];
        for(const rule of rules){const masks=rule[0]===0?Array.from({length:(1<<n)-2},(_,i)=>i+1):Array.from({length:n-1},(_,i)=>(1<<(i+1))-1);for(const mask of masks){let code=logicShape(k,n,mask),valid=true;const seq=[];for(let i=j;i<=count;i+=period){seq.push(code);const next=logicApply(code,rule);if(next===code&&i+period<=count){valid=false;break;}code=next;}if(valid&&(j!==count%period||logicPredict(seq.slice(0,-1),s,type,group)===seq.at(-1)))choices.push(seq);}}
        if(!choices.length){ok=false;break;}seqs.push(choices[fourRand(0,choices.length-1)]);}

      if(!ok)continue;for(let i=0;i<count;i++)items.push(seqs[i%period][Math.floor(i/period)],11);const seq=seqs[count%period];answer=seq.at(-1);if(logicPredict(seq.slice(0,-1),s,type,group)!==answer)continue;
    }
    const [ak,an]=logicDecode(answer),options=[answer];const candidates=[];for(const base of shapes){const [k,n]=logicDecode(base);for(let m=0;m<(1<<n);m++){const code=logicShape(k,n,m);if(code!==answer)candidates.push(code);}}
    if(type===2){const other=shuffled(candidates.filter(c=>logicDecode(c)[0]!==ak));options.push(...other.slice(0,Math.min(2,other.length)));}
    for(const c of shuffled(candidates)){if(options.length===5)break;if(!options.includes(c))options.push(c);}const p=fourPuzzle('shape_logic',s,1,[type,count,period,group,...items,...shuffled(options)]);if(logicAnswer(p.numbers)>=0)return p;
  }
}
function machineConfig(s){const b=fourBand(s);return [[1,9,5,10,150],[2,9,5,10,150],[3,15,5,10,150],[4,20,5,10,150],[5,30,10,20,300],[5,40,15,30,400],[6,50,20,40,500]][b];}
function machinePuzzle(s=0){const [count,max,kmax,bmax,cap]=machineConfig(s),data=[],used=new Set();while(data.length<count*5){const k=fourRand(2,kmax),b=fourRand(1,bmax)*(fourRand(0,1)?1:-1);if(used.has(`${k}:${b}`))continue;const eligible=Array.from({length:max},(_,i)=>i+1).filter(x=>k*x+b>=0&&k*x+b<cap);if(eligible.length<3)continue;const [x,y,z]=shuffled(eligible);used.add(`${k}:${b}`);data.push(x,k*x+b,y,k*y+b,z);}return fourPuzzle('number_machine',s,count,data);}
function machineAnswer(n,i){const [x,a,y,b,z]=n.slice(1+i*5,6+i*5);return a+(b-a)*(z-x)/(y-x);}
function zeroSize(s){return s===0?5:s<=20?3:s<=40?4:s<=60?5:s<=80?6:s<=100?7:8;}
function zeroMax(s){return s===0||s<=60?20:s<=80?30:s<=100?40:50;}
function zeroValid(g,k,max){if(g.length!==k*k||!g.every(v=>Number.isSafeInteger(v)&&v>0))return false;for(let r=0;r<k;r++){const row=g.slice(r*k,(r+1)*k),col=g.filter((_,i)=>i%k===r);if(new Set(row).size!==k||new Set(col).size!==k||row[0]!==row.slice(1).reduce((a,b)=>a+b,0)||col[0]!==col.slice(1).reduce((a,b)=>a+b,0))return false;}return g.every((v,i)=>i<k||i%k===0||v<=max);}
function zeroPuzzle(s=0){const k=zeroSize(s),max=zeroMax(s),fixed=Math.round(k*k*0.4);for(;;){const g=Array(k*k).fill(0);for(let r=1;r<k;r++)for(let c=1;c<k;c++){const allowed=Array.from({length:max},(_,i)=>i+1).filter(v=>!g.slice(r*k,r*k+c).includes(v)&&!g.filter((_,i)=>i%k===c&&i<r*k).includes(v));g[r*k+c]=allowed[fourRand(0,allowed.length-1)];}for(let r=1;r<k;r++)g[r*k]=g.slice(r*k+1,(r+1)*k).reduce((a,b)=>a+b,0);for(let c=1;c<k;c++)g[c]=g.filter((_,i)=>i%k===c&&i>=k).reduce((a,b)=>a+b,0);g[0]=g.slice(1,k).reduce((a,b)=>a+b,0);if(!zeroValid(g,k,max))continue;const ids=new Set(shuffled(g.map((_,i)=>i)).slice(0,fixed));return fourPuzzle('zero_balance',s,k,[...g.map((v,i)=>ids.has(i)?v:0),...shuffled(g.filter((_,i)=>!ids.has(i)))]);}}
function peakConfig(s){return [[3,9],[4,9],[5,9],[6,15],[7,20],[8,30],[8,50]][s===0?2:fourBand(s)];}
function peakPuzzle(s=0){const [k,max]=peakConfig(s);return fourPuzzle('peak_route',s,k,[fourRand(1,9),...Array.from({length:k*k},()=>fourRand(1,max))]);}
function peakBest(n,k){let dp=n.slice(2,2+k);for(let r=1;r<k;r++)dp=Array.from({length:k},(_,c)=>n[2+r*k+c]+Math.max(...dp.slice(Math.max(0,c-1),Math.min(k,c+2))));return Math.max(...dp)+n[1];}
function validateNewAnswer(p,a){const g=a?.grid,n=p.numbers,k=p.target;if(!Array.isArray(g)||!g.every(Number.isSafeInteger))return false;switch(p.gameKey){case 'shape_logic':return g.length===1&&g[0]>=0&&g[0]<=4&&logicAnswer(n)>=0;case 'number_machine':return g.length===k&&g.every((v,i)=>v===machineAnswer(n,i));case 'zero_balance':{const fixed=n.slice(1,1+k*k),pool=n.slice(1+k*k);if(g.length!==pool.length||new Set(g).size!==g.length||g.some(v=>v<0||v>=pool.length))return false;let i=0;return zeroValid(fixed.map(v=>v||pool[g[i++]]),k,zeroMax(n[0]));}case 'peak_route':return g.length===k&&g.every((c,i)=>c>=0&&c<k&&(!i||Math.abs(c-g[i-1])<=1))&&g.reduce((a,c,i)=>a+n[2+(k-1-i)*k+c],n[1])===peakBest(n,k);default:return false;}}
function mineWrongChance(score,first){return first?5000:score<1000?4000:score<10000?3000:score<100000?2000:score<1000000?1500:1000;}
function mineWrongPlan(raw,stage=null,difficulty="Standard"){
  const p=normalizeTwoPlayerFinishProfile(raw),score=stage===null?p.generalScore:tournamentBotSyntheticScoreForStage(stage),first=stage===null&&p.botGameCount<5;
  const chance=mineWrongChance(score,first),config=gameDefinition("mine_field"),range=first?config.botFirstFiveTimingSeconds:botScoreTimingRangeSeconds(config,score);
  const roll=secureRandomInt(0,10000),time=secureBotFinishMsFromSecondRange(range,config.roundDurationMs-1);
  if(roll<chance)return {finishMs:time,leaveMs:null,forcedLoss:true,forcedLossReason:"bot_three_mistakes"};
  if(stage===null&&roll<chance+560)return {finishMs:null,leaveMs:secureRandomInt(0,120)*1000};
  if(stage===null&&roll<chance+560+(difficulty==="Hard"?2530:1070))return {finishMs:null,leaveMs:null};
  return {finishMs:time,leaveMs:null};
}
function shapeWrongPlan(raw,stage=null){const p=normalizeTwoPlayerFinishProfile(raw),s=stage===null?p.generalScore:tournamentBotSyntheticScoreForStage(stage),first=stage===null&&p.botGameCount<5;const chance=first||s<1000?4000:s<10000?3000:s<100000?2000:s<1000000?1200:600;const range=first?[240,300]:botScoreTimingRangeSeconds(gameDefinition('shape_logic'),s);const time=secureBotFinishMsFromSecondRange(range,299999);const roll=secureRandomInt(0,10000);if(roll<chance)return {finishMs:time,leaveMs:null,forcedLoss:true,forcedLossReason:'bot_wrong_answer'};if(stage===null&&roll<chance+560)return {finishMs:null,leaveMs:secureRandomInt(0,120)*1000};if(stage===null&&roll<chance+1630)return {finishMs:null,leaveMs:null};return {finishMs:time,leaveMs:null};}

function generateInfinitePuzzleForGame(gameKey, difficultyValue, stageValue) {
  const stage = Math.max(1, Math.floor(Number(stageValue || 1)));
  switch (normalizeBaseGameKey(gameKey)) {
    case "target_number": return generateInfiniteTargetNumberPuzzle(difficultyValue, stage);
    case "equal_sum": return generateInfiniteEqualSumPuzzle(stage);
    case "total_equals": return generateInfiniteTotalEqualsPuzzle(stage);
    case "ratio_proportion": return generateInfiniteRatioPuzzle(stage);
    case "triple_balance": return generateInfiniteTripleBalancePuzzle(stage);
    case "sort_order": return generateInfiniteSortOrderPuzzle(stage);
    case "dual_pyramid": return generateInfiniteDualPyramidPuzzle(stage);
    case "next_number": return generateInfiniteNextNumberPuzzle(stage);
    case "number_route": return generateRoutePuzzle(true);
    case "total_profit": return profitPuzzle(stage);
    case "password_hunt": return passwordPuzzle(stage);
    case "prime_balloons": return primePuzzle(stage);
    case "train_load": return tenTrain(stage);
    case "gear_balance": return tenGear(stage);
    case "pipe_flow": return tenPipe(stage);
    case "circuit_resistance": return tenCircuit(stage);
    case "rectangle_fit": return tenRect(stage);
    case "team_ranking": return tenRanking(stage);
    case "knot_solver": return tenKnot(stage);
    case "mine_field": return tenMine(stage);
    case "star_constellation": return tenStars(stage);
    case "clock_math": return tenClock(stage);
    case "solution_bottles": return sevenBottle(stage);
    case "compass_turn": return sevenCompass(stage);
    case "zero_rows": return sevenZero(stage);
    case "barter_chain": return sevenBarter(stage);
    case "fuel_route": return sevenFuel(stage);
    case "symmetry_sum": return sevenSym(stage);
    case "balance_bar": return f15Puzzle("balance_bar",stage);
    case "digit_shift": return f15Puzzle("digit_shift",stage);
    case "degree_links": return f15Puzzle("degree_links",stage);
    case "remainder_hunt": return f15Puzzle("remainder_hunt",stage);
    case "elevator_route": return f15Puzzle("elevator_route",stage);
    case "operation_order": return f15Puzzle("operation_order",stage);
    case "slitherlink": return f15Puzzle("slitherlink",stage);
    case "kenken": return f15Puzzle("kenken",stage);
    case "binairo": return f15Puzzle("binairo",stage);
    case "battery_fill": return f15Puzzle("battery_fill",stage);
    case "kakuro": return f15Puzzle("kakuro",stage);
    case "masyu": return f15Puzzle("masyu",stage);
    case "hidato_arrow": return f15Puzzle("hidato_arrow",stage);
    case "factor_blocks": return f15Puzzle("factor_blocks",stage);
    case "slant": return f15Puzzle("slant",stage);
    case "nearest_square": return newSquare(stage);
    case "strip_slide": return newStrip(stage);
    case "target_range": return rangePuzzle(stage);
    case "cross_sum": return newCross(stage);
    case "gem_regions": return sevenGem(stage);

    case "shape_logic": return logicPuzzle(stage);
    case "number_machine": return machinePuzzle(stage);
    case "zero_balance": return zeroPuzzle(stage);
    case "peak_route": return peakPuzzle(stage);
    case "coordinate_route": return coordinatePuzzle(stage);
    case "fixed_chain": return chainPuzzle(stage);
    case "water_balance": return waterPuzzle(stage);
    case "speed_race": return speedPuzzle(stage);
    case "sets": return generateSetsPuzzle(stage);
    case "operation_match": return generateOperationMatchPuzzle(stage);
    case "animal_value": return generateAnimalValuePuzzle(stage);
    case "wrong_numbers": return generateInfiniteWrongNumbersPuzzle(stage);
    case "equation_hunt": return generateInfiniteEquationHuntPuzzle(stage);
    case "consecutive": return generateInfiniteConsecutivePuzzle(stage);
    case "shortest_path": return generateInfiniteShortestPathPuzzle(stage);
    case "digit_attack": return generateInfiniteDigitAttackPuzzle();
    case "total_match": return generateInfiniteTotalMatchPuzzle(stage);
    case "number_puzzle": return generateInfiniteNumberPuzzle(stage);
    case "sudoku": return generateInfiniteSudokuPuzzle(stage);
    case "result_find": return generateInfiniteResultFindPuzzle(stage);
    default: {
      const puzzle = generatePuzzleForGame(gameKey, difficultyValue);
      return { ...puzzle, infiniteStage: stage };
    }
  }
}

// Toplam Kâr, Şifre Avı ve Asal Sayı Balonları — game-specific codecs.
const TRIO_PRODUCT_COUNT=80;
function profitGcd(a,b){while(b){const r=a%b;a=b;b=r;}return a;}
function profitPuzzle(s=0){
  const count=[1,2,3,4,5,6,8][fourBand(s)],ids=shuffled(Array.from({length:TRIO_PRODUCT_COUNT},(_,i)=>i)).slice(0,count),n=[];
  for(const id of ids){const roll=fourRand(1,100);let price;
    if(roll<=50)price=fourRand(1,9)*(fourRand(0,1)?10:100);
    else if(roll<=80)price=fourRand(1,19)*(fourRand(0,1)?5:50);
    else price=fourRand(1,100);
    const unit=100/profitGcd(price,100),rate=unit*fourRand(1,100/unit);n.push(id,price,rate);
  }return fourPuzzle('total_profit',s,1,n);
}
function passwordPuzzle(s=0){const count=[2,3,4,5,6,7,8][fourBand(s)]+(s===0?1:0);return fourPuzzle('password_hunt',s,count,Array.from({length:count},()=>fourRand(0,9)));}
function primePuzzle(s=0){return fourPuzzle('prime_balloons',s,50,[fourRand(1,1000000),2]);}
function primeNumber(n){if(n<2)return false;for(let d=2;d*d<=n;d++)if(n%d===0)return false;return true;}
const primePools=new Map();
function primePool(max,prime){const key=`${max}:${prime}`;if(!primePools.has(key))primePools.set(key,Array.from({length:max-1},(_,i)=>i+1).filter(v=>primeNumber(v)===prime));return primePools.get(key);}
function primeHash(seed,index,salt){return ((seed*48271+(index+1)*104729+salt*69621)%2147483647*48271)%2147483647;}
function primeMax(s,single=true){return (single?[20,50,100,200,300,400,500]:[20,50,100,300,500,1000,2000])[fourBand(s)];}
function primeDuration(p){return Math.max(60,301-Math.max(1,p.numbers[0]))*1000;}
function primeSingle(p){return p.numbers[2]===2;}
function primeSpawnInterval(p){return Math.min(650,Math.floor((primeDuration(p)-7800)/100));}
function primeMaxId(p){return primeSingle(p)?2*Math.floor(Math.ceil(primeDuration(p)/primeSpawnInterval(p))/2):2*Math.ceil(primeDuration(p)/650);}
function primeBornAt(p,id){return primeSingle(p)?id*primeSpawnInterval(p):Math.floor(id/2)*650;}
function primeIsHit(p,id){return id%2===primeHash(p.numbers[1],Math.floor(id/2),1)%2;}
function primeBalloonValue(p,id){const pool=primePool(primeMax(p.numbers[0],primeSingle(p)),primeIsHit(p,id));return pool[primeHash(p.numbers[1],id,2)%pool.length];}
function primeHitResult(p,g){if(!Array.isArray(g)||g.length>52||new Set(g).size!==g.length)return null;let correct=0,wrong=0;const maxId=primeMaxId(p);for(const id of g){if(!Number.isSafeInteger(id)||id<0||id>=maxId||correct>=50||wrong>=3)return null;if(primeIsHit(p,id))correct++;else wrong++;}return {correct,wrong,terminal:correct===50||wrong===3};}
function primeHitsAvailable(p,grid,elapsed){return Array.isArray(grid)&&grid.every(id=>Number.isSafeInteger(id)&&id>=0&&id<primeMaxId(p)&&primeBornAt(p,id)<=elapsed+500);}
function validateTrioAnswer(p,a){const g=a?.grid,n=p.numbers;if(!Array.isArray(g)||!g.every(Number.isSafeInteger))return false;switch(p.gameKey){case 'total_profit':{let total=0;for(let i=1;i<n.length;i+=3)total+=n[i+1]*n[i+2]/100;return g.length===1&&g[0]===total;}case 'password_hunt':return g.length===1&&g[0]===Number(n.slice(1).join(''));case 'prime_balloons':return primeHitResult(p,g)?.terminal===true;default:return false;}}

// On yeni oyun: ortak puzzle zarfı, her oyun için ayrı matematik doğrulaması.
const tenGearTeeth=[3,4,5,6,7,8,9,10,12,14,15,16,18,20,24,30];
const tenGearRestricted=new Set([15,16,18,20,24,30]);
// Separate pools ensure every selection is compatible, even when 7 or 14 occurs.
const tenGearPools=Array.from({length:1000},(_,i)=>i+1).flatMap(product=>{
 const divisors=tenGearTeeth.filter(t=>product%t===0);
 return [{product,options:divisors.filter(t=>t!==7&&t!==14)}, {product,options:divisors.filter(t=>!tenGearRestricted.has(t))}];
});
const tenRectTemplates={"4x4":[[[0,0,1,3],[1,0,2,2],[3,0,1,4],[1,2,1,1],[2,2,1,2],[0,3,2,1]],[[0,0,3,1],[3,0,1,3],[0,1,2,3],[2,1,1,2],[2,3,2,1]],[[0,0,1,2],[1,0,3,1],[1,1,1,1],[2,1,2,3],[0,2,2,2]],[[0,0,3,1],[3,0,1,2],[0,1,1,3],[1,1,2,1],[1,2,3,2]],[[0,0,3,1],[3,0,1,2],[0,1,2,2],[2,1,1,1],[2,2,2,1],[0,3,4,1]],[[0,0,2,1],[2,0,1,3],[3,0,1,4],[0,1,1,3],[1,1,1,2],[1,3,2,1]],[[0,0,1,3],[1,0,3,1],[1,1,2,2],[3,1,1,3],[0,3,3,1]],[[0,0,2,2],[2,0,2,1],[2,1,1,1],[3,1,1,3],[0,2,3,2]],[[0,0,3,1],[3,0,1,2],[0,1,1,2],[1,1,2,1],[1,2,3,1],[0,3,4,1]]],"5x5":[[[0,0,5,1],[0,1,2,2],[2,1,3,1],[2,2,2,1],[4,2,1,3],[0,3,4,2]],[[0,0,1,2],[1,0,2,1],[3,0,1,4],[4,0,1,5],[1,1,1,1],[2,1,1,3],[0,2,2,2],[0,4,4,1]],[[0,0,1,3],[1,0,4,1],[1,1,2,2],[3,1,2,3],[0,3,3,1],[0,4,5,1]],[[0,0,5,1],[0,1,1,3],[1,1,3,2],[4,1,1,4],[1,3,2,1],[3,3,1,2],[0,4,3,1]],[[0,0,2,2],[2,0,1,4],[3,0,2,5],[0,2,1,3],[1,2,1,2],[1,4,2,1]],[[0,0,1,3],[1,0,2,2],[3,0,2,5],[1,2,1,1],[2,2,1,3],[0,3,2,2]],[[0,0,1,5],[1,0,1,3],[2,0,3,1],[2,1,2,2],[4,1,1,4],[1,3,3,2]],[[0,0,4,1],[4,0,1,4],[0,1,3,1],[3,1,1,3],[0,2,1,3],[1,2,2,2],[1,4,4,1]],[[0,0,4,1],[4,0,1,3],[0,1,1,3],[1,1,3,2],[1,3,2,1],[3,3,2,2],[0,4,3,1]],[[0,0,4,1],[4,0,1,4],[0,1,2,1],[2,1,2,2],[0,2,1,3],[1,2,1,1],[1,3,3,1],[1,4,4,1]],[[0,0,1,4],[1,0,2,1],[3,0,2,5],[1,1,1,3],[2,1,1,4],[0,4,2,1]],[[0,0,4,1],[4,0,1,4],[0,1,1,4],[1,1,3,1],[1,2,1,3],[2,2,2,2],[2,4,3,1]],[[0,0,2,2],[2,0,2,3],[4,0,1,5],[0,2,1,2],[1,2,1,1],[1,3,3,1],[0,4,4,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,4],[1,1,2,2],[3,1,1,3],[0,3,3,1],[0,4,5,1]],[[0,0,2,2],[2,0,3,1],[2,1,1,1],[3,1,2,3],[0,2,3,2],[0,4,5,1]],[[0,0,1,3],[1,0,2,2],[3,0,2,1],[3,1,1,1],[4,1,1,4],[1,2,1,1],[2,2,2,3],[0,3,2,2]],[[0,0,1,3],[1,0,4,1],[1,1,3,1],[4,1,1,4],[1,2,2,1],[3,2,1,3],[0,3,3,2]],[[0,0,1,5],[1,0,2,2],[3,0,2,4],[1,2,1,3],[2,2,1,2],[2,4,3,1]],[[0,0,4,1],[4,0,1,2],[0,1,2,2],[2,1,2,1],[2,2,3,1],[0,3,5,2]],[[0,0,4,1],[4,0,1,3],[0,1,1,3],[1,1,3,2],[1,3,4,1],[0,4,5,1]],[[0,0,2,1],[2,0,2,2],[4,0,1,3],[0,1,1,4],[1,1,1,1],[1,2,3,1],[1,3,4,2]],[[0,0,2,2],[2,0,3,1],[2,1,2,2],[4,1,1,4],[0,2,1,3],[1,2,1,1],[1,3,3,2]],[[0,0,1,4],[1,0,2,2],[3,0,2,1],[3,1,1,1],[4,1,1,4],[1,2,3,2],[0,4,4,1]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[0,1,1,4],[1,1,1,3],[2,1,1,2],[2,3,2,1],[1,4,4,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,4],[1,1,2,2],[3,1,1,3],[0,3,2,2],[2,3,1,1],[2,4,3,1]],[[0,0,1,4],[1,0,3,1],[4,0,1,3],[1,1,1,3],[2,1,1,4],[3,1,1,2],[3,3,2,2],[0,4,2,1]]],"4x5":[[[0,0,3,1],[3,0,1,3],[0,1,2,1],[2,1,1,2],[0,2,1,2],[1,2,1,1],[1,3,3,1],[0,4,4,1]],[[0,0,1,3],[1,0,3,1],[1,1,2,2],[3,1,1,3],[0,3,2,2],[2,3,1,1],[2,4,2,1]],[[0,0,2,1],[2,0,1,2],[3,0,1,3],[0,1,1,3],[1,1,1,1],[1,2,2,1],[1,3,3,1],[0,4,4,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,5],[1,1,1,1],[2,1,1,4],[0,2,2,3]],[[0,0,1,3],[1,0,3,1],[1,1,2,2],[3,1,1,3],[0,3,3,1],[0,4,4,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[1,1,1,2],[2,1,1,1],[2,2,2,2],[0,3,2,1],[0,4,4,1]],[[0,0,3,1],[3,0,1,3],[0,1,1,4],[1,1,2,1],[1,2,1,2],[2,2,1,1],[2,3,2,1],[1,4,3,1]],[[0,0,1,3],[1,0,2,2],[3,0,1,4],[1,2,1,1],[2,2,1,2],[0,3,2,2],[2,4,2,1]],[[0,0,1,4],[1,0,2,2],[3,0,1,5],[1,2,1,2],[2,2,1,3],[0,4,2,1]],[[0,0,1,3],[1,0,2,2],[3,0,1,5],[1,2,1,1],[2,2,1,3],[0,3,2,2]],[[0,0,1,2],[1,0,2,1],[3,0,1,4],[1,1,1,1],[2,1,1,3],[0,2,2,3],[2,4,2,1]],[[0,0,3,1],[3,0,1,2],[0,1,2,2],[2,1,1,1],[2,2,2,1],[0,3,4,2]],[[0,0,4,1],[0,1,3,1],[3,1,1,2],[0,2,1,2],[1,2,2,1],[1,3,3,1],[0,4,4,1]],[[0,0,1,3],[1,0,3,1],[1,1,2,1],[3,1,1,3],[1,2,1,1],[2,2,1,2],[0,3,2,2],[2,4,2,1]],[[0,0,1,4],[1,0,2,1],[3,0,1,2],[1,1,1,2],[2,1,1,1],[2,2,2,1],[1,3,3,1],[0,4,4,1]],[[0,0,2,1],[2,0,1,2],[3,0,1,4],[0,1,1,4],[1,1,1,1],[1,2,2,2],[1,4,3,1]],[[0,0,1,3],[1,0,3,1],[1,1,1,2],[2,1,2,3],[0,3,2,1],[0,4,4,1]],[[0,0,1,3],[1,0,1,2],[2,0,2,1],[2,1,1,1],[3,1,1,4],[1,2,2,1],[0,3,3,2]],[[0,0,1,5],[1,0,1,2],[2,0,2,1],[2,1,1,1],[3,1,1,3],[1,2,2,2],[1,4,3,1]],[[0,0,1,3],[1,0,3,1],[1,1,2,1],[3,1,1,4],[1,2,1,1],[2,2,1,3],[0,3,2,2]]],"4x6":[[[0,0,2,2],[2,0,1,3],[3,0,1,6],[0,2,1,4],[1,2,1,1],[1,3,2,3]],[[0,0,2,2],[2,0,2,3],[0,2,1,2],[1,2,1,1],[1,3,3,1],[0,4,4,2]],[[0,0,3,1],[3,0,1,4],[0,1,1,4],[1,1,2,3],[1,4,1,1],[2,4,2,2],[0,5,2,1]],[[0,0,4,1],[0,1,1,3],[1,1,3,1],[1,2,2,2],[3,2,1,3],[0,4,3,1],[0,5,4,1]],[[0,0,4,1],[0,1,2,2],[2,1,2,1],[2,2,1,1],[3,2,1,4],[0,3,3,3]],[[0,0,3,1],[3,0,1,4],[0,1,1,2],[1,1,2,1],[1,2,1,1],[2,2,1,2],[0,3,2,3],[2,4,2,2]],[[0,0,4,1],[0,1,1,4],[1,1,3,1],[1,2,2,3],[3,2,1,4],[0,5,3,1]],[[0,0,1,2],[1,0,3,1],[1,1,1,1],[2,1,1,3],[3,1,1,5],[0,2,2,2],[0,4,3,2]],[[0,0,1,3],[1,0,3,1],[1,1,2,1],[3,1,1,4],[1,2,1,1],[2,2,1,3],[0,3,2,2],[0,5,4,1]],[[0,0,1,4],[1,0,2,1],[3,0,1,6],[1,1,1,3],[2,1,1,5],[0,4,2,2]],[[0,0,1,2],[1,0,3,1],[1,1,1,1],[2,1,2,2],[0,2,2,2],[2,3,1,1],[3,3,1,3],[0,4,3,2]],[[0,0,4,1],[0,1,2,2],[2,1,2,3],[0,3,1,3],[1,3,1,1],[1,4,3,2]],[[0,0,4,1],[0,1,3,1],[3,1,1,3],[0,2,1,4],[1,2,2,2],[1,4,3,2]],[[0,0,1,4],[1,0,3,1],[1,1,1,3],[2,1,2,1],[2,2,1,2],[3,2,1,4],[0,4,3,2]],[[0,0,4,1],[0,1,1,2],[1,1,3,1],[1,2,2,1],[3,2,1,4],[0,3,3,3]],[[0,0,4,1],[0,1,1,4],[1,1,3,1],[1,2,1,3],[2,2,2,4],[0,5,2,1]],[[0,0,3,1],[3,0,1,3],[0,1,1,4],[1,1,1,3],[2,1,1,2],[2,3,2,1],[1,4,3,1],[0,5,4,1]],[[0,0,2,1],[2,0,2,2],[0,1,1,3],[1,1,1,2],[2,2,1,1],[3,2,1,4],[1,3,2,1],[0,4,3,2]],[[0,0,1,4],[1,0,2,2],[3,0,1,6],[1,2,1,2],[2,2,1,4],[0,4,2,2]],[[0,0,3,1],[3,0,1,4],[0,1,2,2],[2,1,1,3],[0,3,1,3],[1,3,1,1],[1,4,3,2]],[[0,0,1,3],[1,0,3,2],[1,2,2,1],[3,2,1,3],[0,3,2,3],[2,3,1,2],[2,5,2,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,4],[1,1,1,2],[2,1,1,3],[0,3,2,1],[0,4,4,2]],[[0,0,1,3],[1,0,1,2],[2,0,2,1],[2,1,1,1],[3,1,1,5],[1,2,2,1],[0,3,3,3]],[[0,0,1,3],[1,0,3,1],[1,1,2,1],[3,1,1,3],[1,2,1,1],[2,2,1,2],[0,3,2,3],[2,4,2,2]],[[0,0,3,1],[3,0,1,3],[0,1,1,3],[1,1,2,2],[1,3,1,1],[2,3,2,2],[0,4,2,1],[0,5,4,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,5],[1,1,1,1],[2,1,1,3],[0,2,2,2],[0,4,3,1],[0,5,4,1]]],"6x6":[[[0,0,3,1],[3,0,1,3],[4,0,2,1],[0,1,1,2],[1,1,2,1],[4,1,1,2],[5,1,1,3],[1,2,1,1],[2,2,1,2],[0,3,2,2],[3,3,2,1],[2,4,4,1],[0,5,6,1]],[[0,0,1,2],[1,0,4,1],[5,0,1,3],[1,1,3,1],[4,1,1,2],[0,2,2,1],[2,2,1,2],[3,2,1,1],[0,3,1,2],[1,3,1,1],[3,3,3,1],[1,4,4,1],[5,4,1,2],[0,5,5,1]],[[0,0,1,4],[1,0,3,1],[4,0,1,2],[5,0,1,3],[1,1,1,3],[2,1,1,2],[3,1,1,1],[3,2,2,1],[2,3,2,2],[4,3,2,3],[0,4,2,1],[0,5,4,1]],[[0,0,4,1],[4,0,1,4],[5,0,1,6],[0,1,3,1],[3,1,1,3],[0,2,1,3],[1,2,2,1],[1,3,1,2],[2,3,1,3],[3,4,2,2],[0,5,2,1]],[[0,0,3,1],[3,0,2,2],[5,0,1,5],[0,1,2,1],[2,1,1,2],[0,2,1,2],[1,2,1,1],[3,2,1,2],[4,2,1,3],[1,3,2,1],[0,4,2,2],[2,4,2,1],[2,5,4,1]],[[0,0,3,1],[3,0,1,2],[4,0,1,4],[5,0,1,6],[0,1,1,2],[1,1,2,1],[1,2,3,1],[0,3,2,2],[2,3,2,1],[2,4,1,1],[3,4,2,2],[0,5,3,1]],[[0,0,4,1],[4,0,1,2],[5,0,1,4],[0,1,1,4],[1,1,3,1],[1,2,1,3],[2,2,1,4],[3,2,2,2],[3,4,3,2],[0,5,2,1]],[[0,0,3,1],[3,0,1,4],[4,0,2,1],[0,1,1,2],[1,1,2,1],[4,1,1,3],[5,1,1,4],[1,2,1,1],[2,2,1,2],[0,3,2,1],[0,4,1,2],[1,4,4,1],[1,5,5,1]],[[0,0,4,1],[4,0,2,2],[0,1,2,2],[2,1,1,3],[3,1,1,1],[3,2,2,2],[5,2,1,4],[0,3,1,3],[1,3,1,1],[1,4,4,2]],[[0,0,2,2],[2,0,1,4],[3,0,1,3],[4,0,2,1],[4,1,1,2],[5,1,1,5],[0,2,1,4],[1,2,1,2],[3,3,2,3],[1,4,2,2]],[[0,0,1,4],[1,0,3,1],[4,0,1,3],[5,0,1,5],[1,1,1,3],[2,1,1,5],[3,1,1,2],[3,3,2,2],[0,4,2,2],[3,5,3,1]],[[0,0,1,4],[1,0,5,1],[1,1,1,3],[2,1,2,2],[4,1,1,3],[5,1,1,5],[2,3,1,3],[3,3,1,1],[0,4,2,2],[3,4,2,2]],[[0,0,3,1],[3,0,1,3],[4,0,2,2],[0,1,1,3],[1,1,2,2],[4,2,1,2],[5,2,1,3],[1,3,3,1],[0,4,2,2],[2,4,3,1],[2,5,4,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,2],[5,0,1,3],[1,1,1,2],[2,1,1,3],[3,1,1,1],[3,2,2,1],[0,3,2,3],[3,3,3,1],[2,4,4,2]],[[0,0,3,1],[3,0,2,2],[5,0,1,3],[0,1,1,5],[1,1,1,4],[2,1,1,3],[3,2,1,2],[4,2,1,1],[4,3,2,2],[2,4,2,1],[1,5,5,1]],[[0,0,2,1],[2,0,1,4],[3,0,2,1],[5,0,1,3],[0,1,1,4],[1,1,1,3],[3,1,1,4],[4,1,1,2],[4,3,2,2],[1,4,2,1],[0,5,6,1]],[[0,0,1,3],[1,0,4,1],[5,0,1,3],[1,1,3,1],[4,1,1,2],[1,2,1,1],[2,2,1,3],[3,2,1,2],[0,3,2,2],[4,3,2,1],[3,4,3,1],[0,5,6,1]],[[0,0,3,1],[3,0,1,3],[4,0,2,2],[0,1,1,2],[1,1,2,1],[1,2,1,1],[2,2,1,3],[4,2,1,1],[5,2,1,3],[0,3,2,3],[3,3,2,2],[2,5,4,1]],[[0,0,4,1],[4,0,2,2],[0,1,2,2],[2,1,1,3],[3,1,1,1],[3,2,3,1],[0,3,1,2],[1,3,1,1],[3,3,2,2],[5,3,1,3],[1,4,2,1],[0,5,5,1]],[[0,0,2,1],[2,0,1,3],[3,0,1,2],[4,0,2,1],[0,1,1,4],[1,1,1,3],[4,1,1,1],[5,1,1,3],[3,2,2,1],[2,3,3,1],[1,4,5,1],[0,5,6,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,4],[5,0,1,5],[1,1,2,1],[3,1,1,3],[1,2,1,1],[2,2,1,3],[0,3,2,1],[0,4,1,2],[1,4,1,1],[3,4,2,1],[1,5,5,1]],[[0,0,3,1],[3,0,1,3],[4,0,2,1],[0,1,1,3],[1,1,2,2],[4,1,1,2],[5,1,1,3],[1,3,1,1],[2,3,1,2],[3,3,2,1],[0,4,2,2],[3,4,3,1],[2,5,4,1]],[[0,0,1,2],[1,0,3,1],[4,0,1,3],[5,0,1,4],[1,1,1,1],[2,1,2,2],[0,2,2,1],[0,3,1,3],[1,3,2,2],[3,3,2,1],[3,4,1,1],[4,4,2,2],[1,5,3,1]],[[0,0,3,1],[3,0,1,3],[4,0,2,2],[0,1,2,1],[2,1,1,4],[0,2,1,4],[1,2,1,3],[4,2,1,1],[5,2,1,2],[3,3,2,1],[3,4,1,1],[4,4,2,2],[1,5,3,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,3],[5,0,1,5],[1,1,1,2],[2,1,2,1],[2,2,1,3],[3,2,1,1],[0,3,2,2],[3,3,2,1],[3,4,1,2],[4,4,1,1],[0,5,3,1],[4,5,2,1]],[[0,0,2,1],[2,0,1,2],[3,0,3,1],[0,1,1,2],[1,1,1,1],[3,1,2,1],[5,1,1,2],[1,2,2,1],[3,2,1,3],[4,2,1,1],[0,3,2,3],[2,3,1,2],[4,3,2,2],[2,5,4,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,2],[5,0,1,3],[1,1,1,2],[2,1,1,4],[3,1,1,1],[3,2,2,1],[0,3,2,1],[3,3,1,2],[4,3,2,3],[0,4,1,2],[1,4,1,1],[1,5,3,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[4,0,2,1],[1,1,1,2],[2,1,1,4],[4,1,1,1],[5,1,1,2],[3,2,2,1],[0,3,2,2],[3,3,3,1],[3,4,2,1],[5,4,1,2],[0,5,5,1]],[[0,0,3,1],[3,0,1,3],[4,0,2,1],[0,1,2,1],[2,1,1,2],[4,1,1,2],[5,1,1,4],[0,2,1,3],[1,2,1,2],[2,3,3,1],[1,4,2,1],[3,4,1,2],[4,4,1,1],[0,5,3,1],[4,5,2,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,2],[4,0,2,1],[1,1,1,1],[2,1,1,3],[4,1,1,1],[5,1,1,3],[0,2,2,1],[3,2,2,2],[0,3,1,3],[1,3,1,2],[2,4,2,1],[4,4,2,2],[1,5,3,1]],[[0,0,4,1],[4,0,1,2],[5,0,1,4],[0,1,1,2],[1,1,3,1],[1,2,1,1],[2,2,1,2],[3,2,2,1],[0,3,2,1],[3,3,1,2],[4,3,1,1],[0,4,1,2],[1,4,2,1],[4,4,2,1],[1,5,5,1]]],"5x6":[[[0,0,3,1],[3,0,1,3],[4,0,1,4],[0,1,2,1],[2,1,1,2],[0,2,1,4],[1,2,1,3],[2,3,2,1],[2,4,1,1],[3,4,2,2],[1,5,2,1]],[[0,0,1,3],[1,0,1,2],[2,0,2,1],[4,0,1,3],[2,1,1,1],[3,1,1,2],[1,2,2,1],[0,3,2,1],[2,3,1,2],[3,3,2,1],[0,4,1,2],[1,4,1,1],[3,4,1,1],[4,4,1,2],[1,5,3,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,3],[4,0,1,5],[1,1,1,1],[2,1,1,2],[0,2,2,1],[0,3,1,2],[1,3,3,1],[1,4,1,1],[2,4,1,2],[3,4,1,1],[0,5,2,1],[3,5,2,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,5],[1,1,2,2],[3,1,1,4],[0,3,2,1],[2,3,1,2],[0,4,1,2],[1,4,1,1],[1,5,4,1]],[[0,0,3,1],[3,0,1,2],[4,0,1,3],[0,1,1,2],[1,1,2,1],[1,2,3,1],[0,3,2,1],[2,3,1,2],[3,3,2,3],[0,4,1,2],[1,4,1,1],[1,5,2,1]],[[0,0,1,4],[1,0,1,2],[2,0,3,1],[2,1,2,1],[4,1,1,2],[1,2,3,1],[1,3,1,1],[2,3,1,2],[3,3,2,1],[0,4,2,1],[3,4,1,1],[4,4,1,2],[0,5,4,1]],[[0,0,1,2],[1,0,4,1],[1,1,2,1],[3,1,2,2],[0,2,3,1],[0,3,1,3],[1,3,2,1],[3,3,1,2],[4,3,1,3],[1,4,1,2],[2,4,1,1],[2,5,2,1]],[[0,0,2,1],[2,0,1,2],[3,0,2,1],[0,1,1,2],[1,1,1,1],[3,1,1,1],[4,1,1,3],[1,2,3,1],[0,3,2,1],[2,3,1,2],[3,3,1,1],[0,4,1,2],[1,4,1,1],[3,4,2,2],[1,5,2,1]],[[0,0,1,2],[1,0,3,1],[4,0,1,3],[1,1,2,1],[3,1,1,2],[0,2,3,1],[0,3,1,3],[1,3,1,2],[2,3,3,1],[2,4,2,1],[4,4,1,2],[1,5,3,1]],[[0,0,1,3],[1,0,1,2],[2,0,3,1],[2,1,2,1],[4,1,1,4],[1,2,3,1],[0,3,2,1],[2,3,2,2],[0,4,1,2],[1,4,1,1],[1,5,4,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[4,0,1,4],[1,1,1,2],[2,1,1,1],[2,2,2,1],[0,3,3,2],[3,3,1,1],[3,4,2,1],[0,5,5,1]],[[0,0,1,3],[1,0,2,1],[3,0,2,2],[1,1,1,2],[2,1,1,1],[2,2,3,1],[0,3,2,1],[2,3,1,2],[3,3,2,1],[0,4,1,2],[1,4,1,1],[3,4,1,1],[4,4,1,2],[1,5,3,1]],[[0,0,2,1],[2,0,1,2],[3,0,2,1],[0,1,1,2],[1,1,1,1],[3,1,1,3],[4,1,1,4],[1,2,2,1],[0,3,2,2],[2,3,1,1],[2,4,2,1],[0,5,5,1]],[[0,0,2,1],[2,0,1,2],[3,0,1,3],[4,0,1,4],[0,1,1,2],[1,1,1,1],[1,2,2,1],[0,3,2,2],[2,3,2,1],[2,4,1,1],[3,4,2,2],[0,5,3,1]],[[0,0,1,2],[1,0,3,1],[4,0,1,2],[1,1,1,1],[2,1,1,2],[3,1,1,1],[0,2,2,1],[3,2,2,1],[0,3,1,2],[1,3,3,1],[4,3,1,3],[1,4,2,1],[3,4,1,2],[0,5,3,1]],[[0,0,4,1],[4,0,1,2],[0,1,2,1],[2,1,1,2],[3,1,1,1],[0,2,1,2],[1,2,1,1],[3,2,2,1],[1,3,3,1],[4,3,1,2],[0,4,2,2],[2,4,2,1],[2,5,3,1]],[[0,0,1,2],[1,0,2,1],[3,0,2,2],[1,1,1,1],[2,1,1,2],[0,2,2,1],[3,2,1,2],[4,2,1,3],[0,3,1,3],[1,3,2,1],[1,4,1,2],[2,4,2,1],[2,5,3,1]],[[0,0,3,1],[3,0,1,2],[4,0,1,4],[0,1,1,4],[1,1,1,2],[2,1,1,1],[2,2,2,1],[1,3,3,1],[1,4,2,1],[3,4,2,2],[0,5,3,1]],[[0,0,3,1],[3,0,1,4],[4,0,1,5],[0,1,2,1],[2,1,1,2],[0,2,1,2],[1,2,1,1],[1,3,2,1],[0,4,4,1],[0,5,5,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,2],[1,1,1,2],[2,1,1,3],[3,1,1,1],[3,2,2,2],[0,3,2,2],[2,4,3,1],[0,5,5,1]],[[0,0,4,1],[4,0,1,4],[0,1,3,1],[3,1,1,3],[0,2,1,3],[1,2,2,1],[1,3,1,2],[2,3,1,3],[3,4,2,2],[0,5,2,1]],[[0,0,2,2],[2,0,3,1],[2,1,1,3],[3,1,2,2],[0,2,1,3],[1,2,1,2],[3,3,1,2],[4,3,1,3],[1,4,2,1],[0,5,4,1]],[[0,0,2,1],[2,0,1,2],[3,0,1,5],[4,0,1,6],[0,1,1,2],[1,1,1,1],[1,2,2,1],[0,3,3,1],[0,4,1,2],[1,4,2,1],[1,5,3,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[4,0,1,5],[1,1,1,2],[2,1,1,1],[2,2,2,1],[0,3,4,1],[0,4,2,2],[2,4,2,1],[2,5,3,1]],[[0,0,2,1],[2,0,1,3],[3,0,2,1],[0,1,1,3],[1,1,1,2],[3,1,1,3],[4,1,1,4],[1,3,2,1],[0,4,2,2],[2,4,2,1],[2,5,3,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,3],[4,0,1,4],[1,1,1,1],[2,1,1,2],[0,2,2,1],[0,3,1,2],[1,3,3,1],[1,4,4,1],[0,5,5,1]],[[0,0,2,1],[2,0,2,2],[4,0,1,3],[0,1,1,5],[1,1,1,1],[1,2,3,1],[1,3,1,3],[2,3,1,2],[3,3,2,1],[3,4,1,1],[4,4,1,2],[2,5,2,1]],[[0,0,2,1],[2,0,1,2],[3,0,1,3],[4,0,1,4],[0,1,1,4],[1,1,1,1],[1,2,2,1],[1,3,1,2],[2,3,2,1],[2,4,1,1],[3,4,2,2],[0,5,3,1]],[[0,0,4,1],[4,0,1,2],[0,1,1,2],[1,1,3,1],[1,2,1,1],[2,2,1,2],[3,2,2,1],[0,3,2,1],[3,3,1,2],[4,3,1,3],[0,4,3,1],[0,5,4,1]],[[0,0,2,2],[2,0,3,1],[2,1,2,1],[4,1,1,3],[0,2,1,2],[1,2,3,1],[1,3,1,1],[2,3,1,2],[3,3,1,1],[0,4,2,2],[3,4,2,1],[2,5,3,1]],[[0,0,1,2],[1,0,3,1],[4,0,1,2],[1,1,1,1],[2,1,1,4],[3,1,1,1],[0,2,2,1],[3,2,2,1],[0,3,1,3],[1,3,1,2],[3,3,1,2],[4,3,1,3],[1,5,3,1]],[[0,0,2,1],[2,0,1,2],[3,0,2,1],[0,1,1,3],[1,1,1,2],[3,1,1,1],[4,1,1,2],[2,2,2,1],[1,3,2,1],[3,3,2,2],[0,4,2,2],[2,4,1,1],[2,5,3,1]],[[0,0,1,3],[1,0,1,2],[2,0,2,1],[4,0,1,3],[2,1,1,1],[3,1,1,2],[1,2,2,1],[0,3,2,1],[2,3,1,2],[3,3,2,3],[0,4,1,2],[1,4,1,1],[1,5,2,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,3],[4,0,1,4],[1,1,1,1],[2,1,1,2],[0,2,2,1],[0,3,1,3],[1,3,1,2],[2,3,2,1],[2,4,1,1],[3,4,2,2],[1,5,2,1]],[[0,0,4,1],[4,0,1,2],[0,1,2,1],[2,1,1,2],[3,1,1,1],[0,2,1,2],[1,2,1,1],[3,2,2,1],[1,3,2,1],[3,3,1,2],[4,3,1,3],[0,4,2,2],[2,4,1,1],[2,5,2,1]],[[0,0,3,1],[3,0,2,2],[0,1,2,1],[2,1,1,2],[0,2,1,3],[1,2,1,1],[3,2,1,1],[4,2,1,3],[1,3,3,1],[1,4,1,1],[2,4,1,2],[3,4,1,1],[0,5,2,1],[3,5,2,1]],[[0,0,2,1],[2,0,1,2],[3,0,2,1],[0,1,1,2],[1,1,1,1],[3,1,1,1],[4,1,1,2],[1,2,3,1],[0,3,2,1],[2,3,1,2],[3,3,2,3],[0,4,1,2],[1,4,1,1],[1,5,2,1]],[[0,0,2,1],[2,0,1,2],[3,0,2,1],[0,1,1,3],[1,1,1,1],[3,1,1,1],[4,1,1,2],[1,2,3,1],[1,3,1,1],[2,3,1,2],[3,3,2,1],[0,4,2,1],[3,4,1,1],[4,4,1,2],[0,5,4,1]]],"5x7":[[[0,0,2,2],[2,0,1,3],[3,0,1,4],[4,0,1,5],[0,2,1,4],[1,2,1,1],[1,3,2,1],[1,4,1,2],[2,4,2,1],[2,5,1,1],[3,5,2,2],[0,6,3,1]],[[0,0,2,2],[2,0,2,1],[4,0,1,4],[2,1,1,1],[3,1,1,3],[0,2,1,2],[1,2,2,1],[1,3,1,1],[2,3,1,2],[0,4,2,2],[3,4,2,1],[2,5,3,1],[0,6,5,1]],[[0,0,1,2],[1,0,4,1],[1,1,3,1],[4,1,1,3],[0,2,4,1],[0,3,1,4],[1,3,1,3],[2,3,2,1],[2,4,1,2],[3,4,2,3],[1,6,2,1]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[0,1,2,1],[2,1,1,2],[0,2,1,3],[1,2,1,1],[1,3,3,1],[1,4,2,1],[3,4,2,2],[0,5,3,1],[0,6,5,1]],[[0,0,1,3],[1,0,4,1],[1,1,2,2],[3,1,1,4],[4,1,1,5],[0,3,3,1],[0,4,1,3],[1,4,2,1],[1,5,3,1],[1,6,4,1]],[[0,0,1,4],[1,0,3,1],[4,0,1,5],[1,1,2,2],[3,1,1,4],[1,3,1,1],[2,3,1,3],[0,4,2,2],[3,5,2,2],[0,6,3,1]],[[0,0,2,2],[2,0,2,1],[4,0,1,3],[2,1,1,3],[3,1,1,2],[0,2,1,3],[1,2,1,2],[3,3,2,1],[1,4,3,1],[4,4,1,3],[0,5,4,2]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[0,1,1,3],[1,1,2,2],[1,3,3,1],[0,4,2,2],[2,4,3,1],[2,5,2,1],[4,5,1,2],[0,6,4,1]],[[0,0,1,4],[1,0,1,3],[2,0,2,2],[4,0,1,5],[2,2,1,1],[3,2,1,3],[1,3,2,1],[0,4,2,3],[2,4,1,1],[2,5,3,2]],[[0,0,3,1],[3,0,2,2],[0,1,1,3],[1,1,2,1],[1,2,4,1],[1,3,2,1],[3,3,1,3],[4,3,1,4],[0,4,3,1],[0,5,1,2],[1,5,2,1],[1,6,3,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,4],[1,1,1,2],[2,1,1,4],[3,1,1,3],[0,3,2,1],[0,4,1,3],[1,4,1,2],[3,4,2,1],[2,5,3,1],[1,6,4,1]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[0,1,1,3],[1,1,2,1],[1,2,1,2],[2,2,1,1],[2,3,2,1],[0,4,3,1],[3,4,2,2],[0,5,1,2],[1,5,2,1],[1,6,4,1]],[[0,0,2,2],[2,0,3,1],[2,1,1,1],[3,1,1,2],[4,1,1,3],[0,2,1,3],[1,2,2,1],[1,3,1,2],[2,3,2,1],[2,4,1,2],[3,4,2,1],[0,5,2,2],[3,5,1,1],[4,5,1,2],[2,6,2,1]],[[0,0,1,3],[1,0,2,2],[3,0,2,1],[3,1,1,1],[4,1,1,2],[1,2,3,1],[0,3,3,1],[3,3,2,2],[0,4,2,1],[2,4,1,2],[0,5,1,2],[1,5,1,1],[3,5,1,1],[4,5,1,2],[1,6,3,1]],[[0,0,1,3],[1,0,1,2],[2,0,3,1],[2,1,1,1],[3,1,1,2],[4,1,1,4],[1,2,2,1],[0,3,4,1],[0,4,1,3],[1,4,1,2],[2,4,2,1],[2,5,3,1],[1,6,4,1]],[[0,0,1,3],[1,0,2,2],[3,0,1,4],[4,0,1,6],[1,2,1,1],[2,2,1,2],[0,3,2,2],[2,4,2,1],[0,5,4,1],[0,6,5,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[4,0,1,3],[1,1,1,2],[2,1,1,1],[2,2,2,1],[0,3,2,2],[2,3,3,1],[2,4,2,1],[4,4,1,3],[0,5,4,2]],[[0,0,3,1],[3,0,1,2],[4,0,1,3],[0,1,1,2],[1,1,2,1],[1,2,3,1],[0,3,3,1],[3,3,2,2],[0,4,2,1],[2,4,1,2],[0,5,1,2],[1,5,1,1],[3,5,1,1],[4,5,1,2],[1,6,3,1]],[[0,0,4,1],[4,0,1,4],[0,1,2,2],[2,1,1,4],[3,1,1,3],[0,3,1,3],[1,3,1,2],[3,4,2,2],[1,5,2,1],[0,6,5,1]],[[0,0,4,1],[4,0,1,3],[0,1,2,1],[2,1,2,2],[0,2,1,4],[1,2,1,2],[2,3,3,1],[1,4,2,2],[3,4,2,3],[0,6,3,1]],[[0,0,1,4],[1,0,1,2],[2,0,2,1],[4,0,1,3],[2,1,1,1],[3,1,1,2],[1,2,2,2],[3,3,2,3],[0,4,3,2],[0,6,5,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,4],[1,1,2,2],[3,1,1,3],[0,3,2,3],[2,3,1,2],[3,4,2,1],[2,5,3,1],[0,6,5,1]],[[0,0,1,3],[1,0,4,1],[1,1,2,2],[3,1,1,3],[4,1,1,4],[0,3,3,1],[0,4,1,3],[1,4,1,2],[2,4,2,1],[2,5,3,1],[1,6,4,1]],[[0,0,4,1],[4,0,1,3],[0,1,1,2],[1,1,3,1],[1,2,1,1],[2,2,1,3],[3,2,1,1],[0,3,2,2],[3,3,2,3],[0,5,3,1],[0,6,5,1]],[[0,0,4,1],[4,0,1,3],[0,1,1,2],[1,1,2,1],[3,1,1,2],[1,2,1,1],[2,2,1,3],[0,3,2,3],[3,3,2,2],[2,5,3,1],[0,6,5,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[4,0,1,3],[1,1,1,2],[2,1,1,1],[2,2,2,1],[0,3,2,2],[2,3,3,1],[2,4,1,1],[3,4,2,3],[0,5,3,2]],[[0,0,1,3],[1,0,4,1],[1,1,1,2],[2,1,2,1],[4,1,1,3],[2,2,1,3],[3,2,1,2],[0,3,2,2],[3,4,2,2],[0,5,1,2],[1,5,2,1],[1,6,4,1]],[[0,0,2,2],[2,0,2,1],[4,0,1,4],[2,1,1,1],[3,1,1,3],[0,2,1,3],[1,2,2,1],[1,3,1,2],[2,3,1,3],[3,4,2,2],[0,5,2,1],[0,6,5,1]],[[0,0,2,2],[2,0,2,1],[4,0,1,3],[2,1,1,3],[3,1,1,2],[0,2,1,3],[1,2,1,2],[3,3,2,3],[1,4,2,1],[0,5,2,2],[2,5,1,1],[2,6,3,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[4,0,1,3],[1,1,1,2],[2,1,1,1],[2,2,2,1],[0,3,2,2],[2,3,3,1],[2,4,2,1],[4,4,1,2],[0,5,4,1],[0,6,5,1]],[[0,0,2,1],[2,0,1,3],[3,0,1,4],[4,0,1,6],[0,1,1,5],[1,1,1,2],[1,3,2,1],[1,4,1,2],[2,4,2,1],[2,5,1,2],[3,5,1,1],[0,6,2,1],[3,6,2,1]],[[0,0,1,3],[1,0,2,1],[3,0,2,2],[1,1,1,2],[2,1,1,3],[3,2,1,2],[4,2,1,5],[0,3,2,1],[0,4,1,2],[1,4,3,1],[1,5,2,1],[3,5,1,2],[0,6,3,1]],[[0,0,2,1],[2,0,1,4],[3,0,2,1],[0,1,1,5],[1,1,1,3],[3,1,1,3],[4,1,1,5],[1,4,3,1],[1,5,1,1],[2,5,1,2],[3,5,1,1],[0,6,2,1],[3,6,2,1]],[[0,0,1,3],[1,0,1,2],[2,0,3,1],[2,1,2,1],[4,1,1,3],[1,2,3,1],[0,3,2,1],[2,3,1,2],[3,3,1,1],[0,4,1,3],[1,4,1,2],[3,4,2,1],[2,5,3,1],[1,6,4,1]],[[0,0,3,1],[3,0,1,2],[4,0,1,4],[0,1,1,2],[1,1,2,1],[1,2,3,1],[0,3,2,1],[2,3,1,2],[3,3,1,1],[0,4,1,3],[1,4,1,1],[3,4,2,2],[1,5,2,1],[1,6,4,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,2],[1,1,1,2],[2,1,1,3],[3,1,1,1],[3,2,2,1],[0,3,2,1],[3,3,1,3],[4,3,1,4],[0,4,3,1],[0,5,2,2],[2,5,1,1],[2,6,2,1]],[[0,0,4,1],[4,0,1,3],[0,1,3,1],[3,1,1,2],[0,2,1,3],[1,2,2,1],[1,3,1,2],[2,3,3,1],[2,4,1,2],[3,4,2,1],[0,5,2,1],[3,5,1,1],[4,5,1,2],[0,6,4,1]],[[0,0,3,1],[3,0,1,2],[4,0,1,4],[0,1,1,2],[1,1,2,1],[1,2,3,1],[0,3,4,1],[0,4,2,1],[2,4,1,2],[3,4,2,1],[0,5,1,2],[1,5,1,1],[3,5,1,1],[4,5,1,2],[1,6,3,1]],[[0,0,1,3],[1,0,1,2],[2,0,2,1],[4,0,1,5],[2,1,1,1],[3,1,1,2],[1,2,2,1],[0,3,2,2],[2,3,2,1],[2,4,1,2],[3,4,1,1],[0,5,1,2],[1,5,1,1],[3,5,2,2],[1,6,2,1]],[[0,0,1,2],[1,0,4,1],[1,1,1,1],[2,1,1,2],[3,1,2,1],[0,2,2,2],[3,2,1,1],[4,2,1,2],[2,3,2,1],[0,4,1,3],[1,4,2,1],[3,4,2,2],[1,5,1,2],[2,5,1,1],[2,6,3,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,2],[1,1,1,2],[2,1,2,1],[2,2,1,2],[3,2,2,1],[0,3,2,1],[3,3,1,3],[4,3,1,4],[0,4,1,3],[1,4,2,1],[1,5,1,2],[2,5,1,1],[2,6,2,1]]],"4x8":[[[0,0,1,2],[1,0,2,1],[3,0,1,3],[1,1,1,1],[2,1,1,2],[0,2,2,1],[0,3,1,2],[1,3,3,1],[1,4,2,1],[3,4,1,2],[0,5,2,3],[2,5,1,1],[2,6,2,2]],[[0,0,1,2],[1,0,3,1],[1,1,1,1],[2,1,1,2],[3,1,1,4],[0,2,2,1],[0,3,1,3],[1,3,2,1],[1,4,1,2],[2,4,1,1],[2,5,2,2],[0,6,2,1],[0,7,4,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,4],[1,1,1,2],[2,1,1,3],[0,3,2,2],[2,4,2,1],[0,5,1,3],[1,5,2,1],[3,5,1,2],[1,6,1,2],[2,6,1,1],[2,7,2,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,3],[1,1,1,1],[2,1,1,2],[0,2,2,2],[2,3,2,2],[0,4,1,2],[1,4,1,1],[1,5,2,1],[3,5,1,2],[0,6,2,2],[2,6,1,1],[2,7,2,1]],[[0,0,1,4],[1,0,2,2],[3,0,1,3],[1,2,1,2],[2,2,1,1],[2,3,2,2],[0,4,2,2],[2,5,1,1],[3,5,1,3],[0,6,3,2]],[[0,0,1,2],[1,0,3,1],[1,1,1,1],[2,1,1,3],[3,1,1,4],[0,2,2,2],[0,4,1,4],[1,4,2,1],[1,5,1,2],[2,5,2,1],[2,6,1,1],[3,6,1,2],[1,7,2,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[1,1,1,2],[2,1,1,1],[2,2,2,1],[0,3,2,1],[2,3,1,2],[3,3,1,3],[0,4,1,3],[1,4,1,1],[1,5,2,1],[1,6,1,1],[2,6,2,2],[0,7,2,1]],[[0,0,3,1],[3,0,1,3],[0,1,1,4],[1,1,1,3],[2,1,1,2],[2,3,2,1],[1,4,2,1],[3,4,1,3],[0,5,3,2],[0,7,4,1]],[[0,0,3,1],[3,0,1,2],[0,1,1,3],[1,1,1,2],[2,1,1,1],[2,2,2,1],[1,3,3,1],[0,4,3,1],[3,4,1,2],[0,5,1,2],[1,5,2,1],[1,6,3,1],[0,7,4,1]],[[0,0,2,1],[2,0,1,3],[3,0,1,4],[0,1,1,4],[1,1,1,2],[1,3,2,1],[1,4,3,1],[0,5,2,1],[2,5,1,2],[3,5,1,3],[0,6,1,2],[1,6,1,1],[1,7,2,1]],[[0,0,1,2],[1,0,3,1],[1,1,2,1],[3,1,1,2],[0,2,3,1],[0,3,2,1],[2,3,2,2],[0,4,1,2],[1,4,1,1],[1,5,2,1],[3,5,1,2],[0,6,3,1],[0,7,4,1]],[[0,0,2,2],[2,0,2,1],[2,1,1,2],[3,1,1,3],[0,2,1,3],[1,2,1,1],[1,3,2,1],[1,4,3,1],[0,5,2,2],[2,5,2,1],[2,6,1,1],[3,6,1,2],[0,7,3,1]],[[0,0,1,3],[1,0,1,2],[2,0,2,1],[2,1,1,1],[3,1,1,3],[1,2,2,1],[0,3,3,1],[0,4,2,2],[2,4,2,1],[2,5,1,1],[3,5,1,2],[0,6,3,1],[0,7,4,1]],[[0,0,2,1],[2,0,1,3],[3,0,1,5],[0,1,1,6],[1,1,1,2],[1,3,2,1],[1,4,1,2],[2,4,1,1],[2,5,2,1],[1,6,2,1],[3,6,1,2],[0,7,3,1]],[[0,0,1,2],[1,0,3,1],[1,1,2,1],[3,1,1,4],[0,2,2,1],[2,2,1,2],[0,3,1,2],[1,3,1,1],[1,4,2,1],[0,5,2,1],[2,5,2,2],[0,6,1,2],[1,6,1,1],[1,7,3,1]],[[0,0,3,1],[3,0,1,2],[0,1,1,3],[1,1,2,1],[1,2,3,1],[1,3,2,1],[3,3,1,2],[0,4,3,1],[0,5,1,2],[1,5,3,1],[1,6,2,1],[3,6,1,2],[0,7,3,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,4],[1,1,1,2],[2,1,1,3],[0,3,2,1],[0,4,1,2],[1,4,3,1],[1,5,1,1],[2,5,1,2],[3,5,1,3],[0,6,2,1],[0,7,3,1]],[[0,0,1,3],[1,0,3,1],[1,1,1,2],[2,1,2,1],[2,2,1,3],[3,2,1,4],[0,3,2,2],[0,5,1,2],[1,5,2,1],[1,6,3,1],[0,7,4,1]],[[0,0,1,3],[1,0,2,2],[3,0,1,4],[1,2,1,1],[2,2,1,2],[0,3,2,3],[2,4,2,1],[2,5,1,1],[3,5,1,3],[0,6,3,2]],[[0,0,1,2],[1,0,3,1],[1,1,2,1],[3,1,1,3],[0,2,3,1],[0,3,1,4],[1,3,2,1],[1,4,1,3],[2,4,2,4],[0,7,2,1]],[[0,0,2,1],[2,0,1,2],[3,0,1,3],[0,1,1,4],[1,1,1,1],[1,2,2,1],[1,3,3,1],[1,4,2,1],[3,4,1,4],[0,5,3,3]],[[0,0,1,3],[1,0,2,1],[3,0,1,4],[1,1,1,2],[2,1,1,3],[0,3,2,2],[2,4,2,3],[0,5,1,3],[1,5,1,2],[1,7,3,1]],[[0,0,2,1],[2,0,2,2],[0,1,1,4],[1,1,1,3],[2,2,1,2],[3,2,1,4],[1,4,2,1],[0,5,2,2],[2,5,1,1],[2,6,2,1],[0,7,4,1]],[[0,0,1,3],[1,0,1,2],[2,0,2,1],[2,1,1,1],[3,1,1,4],[1,2,2,1],[0,3,3,1],[0,4,2,2],[2,4,1,1],[2,5,2,1],[0,6,4,2]],[[0,0,2,1],[2,0,1,4],[3,0,1,5],[0,1,1,4],[1,1,1,3],[1,4,2,1],[0,5,2,1],[2,5,2,2],[0,6,1,2],[1,6,1,1],[1,7,3,1]],[[0,0,3,1],[3,0,1,3],[0,1,1,3],[1,1,2,2],[1,3,1,1],[2,3,2,3],[0,4,2,1],[0,5,1,2],[1,5,1,1],[1,6,3,1],[0,7,4,1]],[[0,0,2,1],[2,0,2,2],[0,1,1,3],[1,1,1,2],[2,2,1,1],[3,2,1,6],[1,3,2,1],[0,4,2,1],[2,4,1,2],[0,5,1,3],[1,5,1,1],[1,6,2,2]],[[0,0,3,1],[3,0,1,2],[0,1,1,3],[1,1,2,1],[1,2,3,1],[1,3,1,1],[2,3,2,2],[0,4,2,2],[2,5,1,1],[3,5,1,2],[0,6,3,1],[0,7,4,1]],[[0,0,1,4],[1,0,3,1],[1,1,1,3],[2,1,2,1],[2,2,1,2],[3,2,1,5],[0,4,3,1],[0,5,2,1],[2,5,1,2],[0,6,1,2],[1,6,1,1],[1,7,3,1]],[[0,0,1,2],[1,0,3,1],[1,1,2,1],[3,1,1,4],[0,2,3,1],[0,3,2,1],[2,3,1,2],[0,4,1,3],[1,4,1,2],[2,5,2,1],[1,6,3,1],[0,7,4,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,4],[1,1,1,1],[2,1,1,3],[0,2,2,1],[0,3,1,3],[1,3,1,1],[1,4,3,1],[1,5,2,1],[3,5,1,2],[0,6,3,1],[0,7,4,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,4],[1,1,1,1],[2,1,1,3],[0,2,2,2],[0,4,1,2],[1,4,3,1],[1,5,2,1],[3,5,1,2],[0,6,2,2],[2,6,1,1],[2,7,2,1]],[[0,0,1,3],[1,0,2,1],[3,0,1,2],[1,1,1,2],[2,1,1,1],[2,2,2,3],[0,3,2,1],[0,4,1,3],[1,4,1,1],[1,5,2,1],[3,5,1,3],[1,6,1,1],[2,6,1,2],[0,7,2,1]],[[0,0,4,1],[0,1,2,1],[2,1,2,2],[0,2,1,2],[1,2,1,1],[1,3,2,1],[3,3,1,2],[0,4,3,1],[0,5,1,3],[1,5,1,2],[2,5,2,1],[2,6,1,1],[3,6,1,2],[1,7,2,1]],[[0,0,1,2],[1,0,3,1],[1,1,2,1],[3,1,1,2],[0,2,2,2],[2,2,1,1],[2,3,2,1],[0,4,1,3],[1,4,2,1],[3,4,1,2],[1,5,1,2],[2,5,1,1],[2,6,2,2],[0,7,2,1]],[[0,0,1,3],[1,0,1,2],[2,0,2,1],[2,1,1,1],[3,1,1,3],[1,2,2,1],[0,3,2,2],[2,3,1,1],[2,4,2,1],[0,5,1,2],[1,5,3,1],[1,6,2,1],[3,6,1,2],[0,7,3,1]],[[0,0,3,1],[3,0,1,2],[0,1,1,3],[1,1,1,2],[2,1,1,1],[2,2,2,1],[1,3,2,1],[3,3,1,2],[0,4,3,1],[0,5,1,3],[1,5,1,2],[2,5,2,1],[2,6,1,1],[3,6,1,2],[1,7,2,1]],[[0,0,2,1],[2,0,2,2],[0,1,1,2],[1,1,1,1],[1,2,2,1],[3,2,1,2],[0,3,2,2],[2,3,1,1],[2,4,2,1],[0,5,1,3],[1,5,2,1],[3,5,1,2],[1,6,1,2],[2,6,1,1],[2,7,2,1]],[[0,0,1,2],[1,0,2,1],[3,0,1,4],[1,1,1,1],[2,1,1,3],[0,2,2,1],[0,3,1,2],[1,3,1,1],[1,4,3,1],[0,5,2,1],[2,5,1,2],[3,5,1,3],[0,6,1,2],[1,6,1,1],[1,7,2,1]]],"7x7":[[[0,0,4,1],[4,0,2,2],[6,0,1,3],[0,1,3,1],[3,1,1,3],[0,2,1,4],[1,2,2,2],[4,2,1,4],[5,2,1,1],[5,3,2,2],[1,4,3,2],[5,5,1,1],[6,5,1,2],[0,6,6,1]],[[0,0,2,2],[2,0,4,1],[6,0,1,4],[2,1,1,3],[3,1,1,4],[4,1,1,5],[5,1,1,3],[0,2,1,3],[1,2,1,2],[1,4,2,1],[5,4,2,2],[0,5,4,1],[0,6,7,1]],[[0,0,4,1],[4,0,1,3],[5,0,2,1],[0,1,1,3],[1,1,3,1],[5,1,1,4],[6,1,1,6],[1,2,2,2],[3,2,1,1],[3,3,2,2],[0,4,2,3],[2,4,1,1],[2,5,4,2]],[[0,0,1,3],[1,0,3,1],[4,0,1,3],[5,0,1,5],[6,0,1,6],[1,1,2,1],[3,1,1,2],[1,2,1,1],[2,2,1,3],[0,3,2,2],[3,3,2,2],[0,5,3,2],[3,5,3,1],[3,6,4,1]],[[0,0,3,1],[3,0,1,3],[4,0,2,2],[6,0,1,4],[0,1,1,3],[1,1,2,2],[4,2,1,4],[5,2,1,2],[1,3,1,1],[2,3,2,2],[0,4,2,1],[5,4,2,3],[0,5,4,1],[0,6,5,1]],[[0,0,4,1],[4,0,1,4],[5,0,2,2],[0,1,1,5],[1,1,3,1],[1,2,1,3],[2,2,2,2],[5,2,1,3],[6,2,1,5],[2,4,3,1],[1,5,3,1],[4,5,2,2],[0,6,4,1]],[[0,0,2,2],[2,0,1,3],[3,0,1,5],[4,0,2,2],[6,0,1,4],[0,2,1,3],[1,2,1,1],[4,2,1,3],[5,2,1,2],[1,3,2,2],[5,4,2,2],[0,5,2,2],[2,5,3,1],[2,6,5,1]],[[0,0,2,2],[2,0,1,3],[3,0,2,2],[5,0,1,4],[6,0,1,5],[0,2,1,4],[1,2,1,3],[3,2,1,1],[4,2,1,2],[2,3,2,2],[4,4,2,1],[1,5,6,1],[0,6,7,1]],[[0,0,4,1],[4,0,1,4],[5,0,1,5],[6,0,1,6],[0,1,1,2],[1,1,3,1],[1,2,2,1],[3,2,1,2],[0,3,3,2],[3,4,2,1],[0,5,6,1],[0,6,7,1]],[[0,0,4,1],[4,0,2,2],[6,0,1,4],[0,1,2,2],[2,1,1,3],[3,1,1,6],[4,2,1,5],[5,2,1,2],[0,3,1,4],[1,3,1,1],[1,4,2,3],[5,4,2,3]],[[0,0,4,1],[4,0,1,3],[5,0,2,2],[0,1,1,4],[1,1,2,2],[3,1,1,3],[5,2,1,1],[6,2,1,3],[1,3,1,2],[2,3,1,4],[4,3,2,1],[3,4,3,1],[0,5,2,2],[3,5,4,2]],[[0,0,1,3],[1,0,4,1],[5,0,1,3],[6,0,1,4],[1,1,2,2],[3,1,1,5],[4,1,1,2],[0,3,2,4],[2,3,1,3],[4,3,2,1],[4,4,3,2],[2,6,5,1]],[[0,0,1,5],[1,0,2,2],[3,0,1,4],[4,0,3,1],[4,1,2,2],[6,1,1,4],[1,2,1,3],[2,2,1,2],[4,3,1,1],[5,3,1,2],[2,4,3,1],[0,5,7,2]],[[0,0,4,1],[4,0,2,2],[6,0,1,4],[0,1,2,2],[2,1,1,3],[3,1,1,2],[4,2,1,1],[5,2,1,2],[0,3,1,4],[1,3,1,1],[3,3,2,1],[1,4,6,3]],[[0,0,4,1],[4,0,2,2],[6,0,1,5],[0,1,1,5],[1,1,2,1],[3,1,1,6],[1,2,1,4],[2,2,1,5],[4,2,1,5],[5,2,1,3],[5,5,2,2],[0,6,2,1]],[[0,0,3,1],[3,0,1,5],[4,0,2,2],[6,0,1,4],[0,1,1,3],[1,1,2,2],[4,2,1,3],[5,2,1,2],[1,3,1,1],[2,3,1,4],[0,4,2,3],[5,4,2,3],[3,5,2,2]],[[0,0,2,1],[2,0,2,2],[4,0,1,3],[5,0,2,2],[0,1,1,4],[1,1,1,3],[2,2,1,2],[3,2,1,5],[5,2,1,1],[6,2,1,5],[4,3,2,4],[1,4,2,1],[0,5,3,2]],[[0,0,5,1],[5,0,1,3],[6,0,1,4],[0,1,1,5],[1,1,1,4],[2,1,3,1],[2,2,1,3],[3,2,1,4],[4,2,1,1],[4,3,2,1],[4,4,3,2],[1,5,2,1],[0,6,7,1]],[[0,0,2,2],[2,0,1,5],[3,0,2,2],[5,0,1,4],[6,0,1,5],[0,2,1,5],[1,2,1,4],[3,2,1,3],[4,2,1,2],[4,4,2,1],[2,5,3,1],[5,5,2,2],[1,6,4,1]],[[0,0,1,4],[1,0,3,1],[4,0,1,3],[5,0,2,2],[1,1,2,2],[3,1,1,5],[5,2,1,1],[6,2,1,3],[1,3,1,1],[2,3,1,4],[4,3,2,2],[0,4,2,3],[4,5,3,1],[3,6,4,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,3],[5,0,2,2],[1,1,2,2],[3,1,1,4],[5,2,1,1],[6,2,1,4],[0,3,3,1],[4,3,2,2],[0,4,2,2],[2,4,1,1],[2,5,4,1],[0,6,7,1]],[[0,0,1,3],[1,0,4,1],[5,0,2,2],[1,1,2,1],[3,1,1,4],[4,1,1,3],[1,2,1,1],[2,2,1,4],[5,2,1,2],[6,2,1,5],[0,3,2,3],[4,4,2,1],[3,5,3,2],[0,6,3,1]],[[0,0,1,4],[1,0,5,1],[6,0,1,4],[1,1,2,2],[3,1,3,1],[3,2,2,1],[5,2,1,2],[1,3,1,1],[2,3,2,2],[4,3,1,3],[0,4,2,1],[5,4,2,2],[0,5,4,1],[0,6,7,1]]],"6x7":[[[0,0,1,3],[1,0,1,2],[2,0,3,1],[5,0,1,4],[2,1,2,1],[4,1,1,3],[1,2,3,1],[0,3,4,1],[0,4,2,2],[2,4,4,1],[2,5,3,1],[5,5,1,2],[0,6,5,1]],[[0,0,1,4],[1,0,4,1],[5,0,1,4],[1,1,2,2],[3,1,1,4],[4,1,1,3],[1,3,1,1],[2,3,1,2],[0,4,2,2],[4,4,2,2],[2,5,2,1],[0,6,6,1]],[[0,0,4,1],[4,0,1,3],[5,0,1,4],[0,1,3,1],[3,1,1,2],[0,2,1,3],[1,2,1,2],[2,2,1,1],[2,3,3,1],[1,4,2,1],[3,4,3,2],[0,5,2,2],[2,5,1,1],[2,6,4,1]],[[0,0,3,1],[3,0,1,4],[4,0,2,2],[0,1,2,2],[2,1,1,3],[4,2,1,3],[5,2,1,4],[0,3,1,3],[1,3,1,2],[2,4,2,1],[1,5,4,1],[0,6,6,1]],[[0,0,2,2],[2,0,4,1],[2,1,2,2],[4,1,1,4],[5,1,1,5],[0,2,1,3],[1,2,1,2],[2,3,1,1],[3,3,1,2],[1,4,2,1],[0,5,5,1],[0,6,6,1]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[5,0,1,5],[0,1,2,1],[2,1,1,2],[0,2,1,3],[1,2,1,1],[1,3,3,1],[1,4,1,1],[2,4,1,3],[3,4,2,1],[0,5,2,2],[3,5,3,2]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[5,0,1,6],[0,1,1,3],[1,1,2,2],[1,3,3,1],[0,4,3,1],[3,4,2,2],[0,5,1,2],[1,5,2,1],[1,6,5,1]],[[0,0,3,1],[3,0,1,3],[4,0,2,2],[0,1,1,2],[1,1,2,1],[1,2,1,1],[2,2,1,4],[4,2,1,1],[5,2,1,3],[0,3,2,3],[3,3,2,2],[3,5,3,2],[0,6,3,1]],[[0,0,2,2],[2,0,1,3],[3,0,1,4],[4,0,2,2],[0,2,1,2],[1,2,1,1],[4,2,1,4],[5,2,1,5],[1,3,2,1],[0,4,2,3],[2,4,2,2],[2,6,3,1]],[[0,0,2,2],[2,0,3,1],[5,0,1,3],[2,1,1,2],[3,1,1,3],[4,1,1,2],[0,2,1,4],[1,2,1,1],[1,3,2,1],[4,3,2,2],[1,4,3,1],[1,5,5,1],[0,6,6,1]],[[0,0,4,1],[4,0,1,3],[5,0,1,4],[0,1,1,2],[1,1,3,1],[1,2,1,1],[2,2,1,4],[3,2,1,1],[0,3,2,3],[3,3,2,1],[3,4,1,2],[4,4,2,3],[0,6,4,1]],[[0,0,1,3],[1,0,4,1],[5,0,1,3],[1,1,3,1],[4,1,1,2],[1,2,2,1],[3,2,1,3],[0,3,3,1],[4,3,2,1],[0,4,1,3],[1,4,2,1],[4,4,1,1],[5,4,1,3],[1,5,4,2]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,2,2],[1,2,1,2],[2,2,1,3],[4,2,1,2],[5,2,1,4],[0,4,2,2],[3,4,2,1],[2,5,3,1],[0,6,6,1]],[[0,0,2,2],[2,0,1,3],[3,0,2,1],[5,0,1,3],[3,1,1,3],[4,1,1,2],[0,2,1,3],[1,2,1,1],[1,3,2,2],[4,3,2,1],[3,4,2,1],[5,4,1,3],[0,5,5,2]],[[0,0,2,2],[2,0,4,1],[2,1,3,1],[5,1,1,3],[0,2,3,1],[3,2,1,3],[4,2,1,2],[0,3,1,4],[1,3,2,2],[4,4,2,2],[1,5,3,1],[1,6,5,1]],[[0,0,3,1],[3,0,1,4],[4,0,2,2],[0,1,1,4],[1,1,2,2],[4,2,1,3],[5,2,1,4],[1,3,1,2],[2,3,1,1],[2,4,2,1],[0,5,5,1],[0,6,6,1]],[[0,0,1,4],[1,0,2,2],[3,0,1,5],[4,0,2,2],[1,2,1,2],[2,2,1,3],[4,2,1,3],[5,2,1,4],[0,4,2,1],[0,5,3,2],[3,5,2,1],[3,6,3,1]],[[0,0,1,2],[1,0,4,1],[5,0,1,6],[1,1,3,1],[4,1,1,3],[0,2,2,1],[2,2,2,2],[0,3,1,3],[1,3,1,2],[2,4,1,1],[3,4,2,2],[1,5,2,1],[0,6,6,1]],[[0,0,3,1],[3,0,1,2],[4,0,1,4],[5,0,1,5],[0,1,1,3],[1,1,2,1],[1,2,3,1],[1,3,1,1],[2,3,1,4],[3,3,1,1],[0,4,2,3],[3,4,2,1],[3,5,3,2]],[[0,0,1,5],[1,0,1,4],[2,0,1,3],[3,0,2,1],[5,0,1,4],[3,1,1,2],[4,1,1,3],[2,3,2,1],[1,4,3,1],[4,4,2,2],[0,5,2,2],[2,5,2,1],[2,6,4,1]],[[0,0,2,2],[2,0,3,1],[5,0,1,4],[2,1,1,3],[3,1,1,4],[4,1,1,3],[0,2,1,4],[1,2,1,2],[1,4,2,1],[4,4,2,1],[1,5,4,1],[5,5,1,2],[0,6,5,1]],[[0,0,1,3],[1,0,4,1],[5,0,1,4],[1,1,3,1],[4,1,1,3],[1,2,2,1],[3,2,1,3],[0,3,3,1],[0,4,1,2],[1,4,2,1],[4,4,2,3],[1,5,1,1],[2,5,2,2],[0,6,2,1]],[[0,0,3,1],[3,0,1,3],[4,0,2,2],[0,1,1,3],[1,1,2,2],[4,2,1,1],[5,2,1,3],[1,3,4,1],[0,4,2,3],[2,4,1,2],[3,4,2,1],[3,5,1,1],[4,5,2,2],[2,6,2,1]],[[0,0,1,2],[1,0,3,1],[4,0,1,2],[5,0,1,4],[1,1,1,1],[2,1,1,4],[3,1,1,1],[0,2,2,2],[3,2,2,2],[0,4,1,3],[1,4,1,2],[3,4,3,1],[2,5,4,1],[1,6,5,1]],[[0,0,2,2],[2,0,1,3],[3,0,1,4],[4,0,2,2],[0,2,1,3],[1,2,1,1],[4,2,1,2],[5,2,1,5],[1,3,2,1],[1,4,1,1],[2,4,1,2],[3,4,2,3],[0,5,2,1],[0,6,3,1]]],"6x8":[[[0,0,4,1],[4,0,2,2],[0,1,1,4],[1,1,2,2],[3,1,1,5],[4,2,1,4],[5,2,1,5],[1,3,1,2],[2,3,1,4],[0,5,2,3],[3,6,2,1],[2,7,4,1]],[[0,0,1,4],[1,0,4,1],[5,0,1,4],[1,1,3,1],[4,1,1,2],[1,2,2,2],[3,2,1,1],[3,3,2,1],[0,4,2,2],[2,4,4,1],[2,5,2,1],[4,5,2,3],[0,6,4,2]],[[0,0,2,1],[2,0,1,5],[3,0,2,1],[5,0,1,4],[0,1,1,5],[1,1,1,4],[3,1,1,5],[4,1,1,3],[4,4,2,1],[1,5,2,1],[4,5,1,2],[5,5,1,3],[0,6,4,1],[0,7,5,1]],[[0,0,1,5],[1,0,1,4],[2,0,4,1],[2,1,2,2],[4,1,1,4],[5,1,1,5],[2,3,1,1],[3,3,1,2],[1,4,2,1],[0,5,2,3],[2,5,3,1],[2,6,4,2]],[[0,0,1,4],[1,0,5,1],[1,1,2,2],[3,1,3,1],[3,2,2,2],[5,2,1,3],[1,3,1,1],[2,3,1,4],[0,4,2,3],[3,4,1,2],[4,4,1,1],[4,5,2,1],[3,6,3,2],[0,7,3,1]],[[0,0,2,2],[2,0,1,4],[3,0,2,2],[5,0,1,5],[0,2,1,4],[1,2,1,3],[3,2,1,2],[4,2,1,3],[2,4,2,1],[1,5,2,1],[3,5,3,3],[0,6,3,2]],[[0,0,2,2],[2,0,1,4],[3,0,2,2],[5,0,1,4],[0,2,1,3],[1,2,1,2],[3,2,1,4],[4,2,1,2],[1,4,2,1],[4,4,2,2],[0,5,2,2],[2,5,1,1],[2,6,4,1],[0,7,6,1]],[[0,0,4,1],[4,0,2,2],[0,1,2,2],[2,1,2,3],[4,2,1,4],[5,2,1,5],[0,3,1,4],[1,3,1,2],[2,4,1,1],[3,4,1,2],[1,5,2,2],[3,6,2,1],[0,7,6,1]],[[0,0,1,4],[1,0,4,1],[5,0,1,6],[1,1,3,1],[4,1,1,3],[1,2,1,2],[2,2,1,5],[3,2,1,2],[0,4,2,3],[3,4,2,2],[3,6,3,2],[0,7,3,1]],[[0,0,1,4],[1,0,2,2],[3,0,3,1],[3,1,1,3],[4,1,2,2],[1,2,1,2],[2,2,1,5],[4,3,1,1],[5,3,1,3],[0,4,2,3],[3,4,2,2],[3,6,3,2],[0,7,3,1]],[[0,0,1,4],[1,0,4,1],[5,0,1,5],[1,1,3,1],[4,1,1,4],[1,2,2,2],[3,2,1,4],[0,4,3,2],[4,5,2,2],[0,6,2,2],[2,6,2,1],[2,7,4,1]],[[0,0,3,1],[3,0,2,2],[5,0,1,3],[0,1,1,3],[1,1,2,2],[3,2,1,4],[4,2,1,1],[1,3,1,1],[2,3,1,3],[4,3,2,2],[0,4,2,2],[4,5,1,1],[5,5,1,3],[0,6,5,2]],[[0,0,2,2],[2,0,4,1],[2,1,2,2],[4,1,1,4],[5,1,1,5],[0,2,1,4],[1,2,1,1],[1,3,3,1],[1,4,2,2],[3,4,1,1],[3,5,2,1],[0,6,6,2]],[[0,0,2,2],[2,0,3,1],[5,0,1,3],[2,1,1,2],[3,1,1,4],[4,1,1,2],[0,2,1,5],[1,2,1,1],[1,3,2,2],[4,3,2,2],[1,5,5,2],[0,7,6,1]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,2,1],[4,1,1,3],[5,1,1,4],[1,2,1,2],[2,2,1,3],[0,4,2,3],[3,4,2,1],[2,5,4,2],[0,7,6,1]],[[0,0,5,1],[5,0,1,4],[0,1,2,2],[2,1,3,1],[2,2,1,3],[3,2,1,4],[4,2,1,2],[0,3,1,5],[1,3,1,2],[4,4,2,2],[1,5,2,3],[3,6,3,2]],[[0,0,5,1],[5,0,1,4],[0,1,1,4],[1,1,2,2],[3,1,1,4],[4,1,1,3],[1,3,1,2],[2,3,1,3],[4,4,2,1],[0,5,2,3],[3,5,2,1],[5,5,1,3],[2,6,3,2]],[[0,0,3,1],[3,0,2,2],[5,0,1,4],[0,1,1,4],[1,1,2,3],[3,2,1,3],[4,2,1,2],[1,4,1,1],[2,4,1,2],[4,4,2,1],[0,5,2,3],[3,5,3,1],[2,6,4,2]],[[0,0,1,4],[1,0,2,2],[3,0,1,3],[4,0,2,2],[1,2,1,2],[2,2,1,4],[4,2,1,1],[5,2,1,5],[3,3,2,3],[0,4,2,2],[0,6,1,2],[1,6,4,1],[1,7,5,1]],[[0,0,2,2],[2,0,1,3],[3,0,1,4],[4,0,1,5],[5,0,1,6],[0,2,1,5],[1,2,1,1],[1,3,2,1],[1,4,1,2],[2,4,2,1],[2,5,3,1],[1,6,5,1],[0,7,6,1]],[[0,0,3,1],[3,0,1,3],[4,0,1,5],[5,0,1,6],[0,1,1,3],[1,1,2,2],[1,3,3,1],[0,4,2,1],[2,4,1,2],[3,4,1,1],[0,5,1,3],[1,5,1,1],[3,5,2,1],[1,6,5,2]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[5,0,1,6],[0,1,2,1],[2,1,1,2],[0,2,1,3],[1,2,1,2],[2,3,2,1],[1,4,2,1],[3,4,2,2],[0,5,2,3],[2,5,1,1],[2,6,4,2]],[[0,0,2,1],[2,0,1,4],[3,0,3,1],[0,1,1,4],[1,1,1,3],[3,1,1,3],[4,1,1,4],[5,1,1,5],[1,4,3,1],[0,5,3,2],[3,5,2,1],[3,6,1,1],[4,6,2,2],[0,7,4,1]],[[0,0,4,1],[4,0,2,2],[0,1,1,3],[1,1,3,1],[1,2,4,1],[5,2,1,6],[1,3,3,1],[4,3,1,3],[0,4,2,1],[2,4,2,2],[0,5,1,3],[1,5,1,2],[2,6,3,1],[1,7,4,1]]],"5x9":[[[0,0,3,1],[3,0,2,2],[0,1,1,3],[1,1,1,2],[2,1,1,1],[2,2,3,1],[1,3,4,1],[0,4,3,1],[3,4,2,2],[0,5,2,3],[2,5,1,1],[2,6,3,2],[0,8,5,1]],[[0,0,2,2],[2,0,3,1],[2,1,2,2],[4,1,1,3],[0,2,1,4],[1,2,1,3],[2,3,1,2],[3,3,1,1],[3,4,2,1],[1,5,3,1],[4,5,1,3],[0,6,2,3],[2,6,2,2],[2,8,3,1]],[[0,0,1,2],[1,0,3,1],[4,0,1,4],[1,1,2,1],[3,1,1,2],[0,2,2,2],[2,2,1,1],[2,3,2,1],[0,4,1,4],[1,4,4,1],[1,5,2,3],[3,5,2,4],[0,8,3,1]],[[0,0,4,1],[4,0,1,4],[0,1,1,5],[1,1,2,2],[3,1,1,3],[1,3,1,3],[2,3,1,4],[3,4,2,1],[3,5,1,2],[4,5,1,4],[0,6,2,3],[2,7,2,2]],[[0,0,1,3],[1,0,4,1],[1,1,1,2],[2,1,1,3],[3,1,1,4],[4,1,1,5],[0,3,2,1],[0,4,1,4],[1,4,2,1],[1,5,1,3],[2,5,2,1],[2,6,3,2],[0,8,5,1]],[[0,0,1,3],[1,0,4,1],[1,1,2,2],[3,1,1,3],[4,1,1,4],[0,3,3,1],[0,4,1,3],[1,4,1,2],[2,4,2,1],[2,5,3,1],[1,6,2,1],[3,6,2,3],[0,7,3,2]],[[0,0,4,1],[4,0,1,4],[0,1,2,1],[2,1,1,5],[3,1,1,3],[0,2,1,5],[1,2,1,4],[3,4,2,2],[1,6,2,1],[3,6,1,2],[4,6,1,3],[0,7,3,1],[0,8,4,1]],[[0,0,2,2],[2,0,1,5],[3,0,2,3],[0,2,1,4],[1,2,1,3],[3,3,1,4],[4,3,1,5],[1,5,2,1],[0,6,3,1],[0,7,2,2],[2,7,2,1],[2,8,3,1]],[[0,0,2,2],[2,0,1,3],[3,0,1,5],[4,0,1,6],[0,2,1,4],[1,2,1,1],[1,3,2,2],[1,5,3,1],[0,6,2,1],[2,6,1,2],[3,6,2,3],[0,7,1,2],[1,7,1,1],[1,8,2,1]],[[0,0,4,1],[4,0,1,2],[0,1,2,1],[2,1,1,5],[3,1,1,1],[0,2,1,7],[1,2,1,4],[3,2,2,2],[3,4,1,3],[4,4,1,4],[1,6,2,1],[1,7,1,2],[2,7,2,1],[2,8,3,1]],[[0,0,2,2],[2,0,1,4],[3,0,1,5],[4,0,1,6],[0,2,1,5],[1,2,1,2],[1,4,2,1],[1,5,1,2],[2,5,2,1],[2,6,1,1],[3,6,2,3],[0,7,3,2]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[0,1,1,3],[1,1,2,2],[1,3,3,1],[0,4,2,2],[2,4,3,1],[2,5,1,2],[3,5,2,4],[0,6,1,3],[1,6,1,1],[1,7,2,2]],[[0,0,2,2],[2,0,2,1],[4,0,1,4],[2,1,1,1],[3,1,1,3],[0,2,3,1],[0,3,1,3],[1,3,1,2],[2,3,1,1],[2,4,3,1],[1,5,3,1],[4,5,1,3],[0,6,4,2],[0,8,5,1]],[[0,0,1,3],[1,0,2,2],[3,0,1,5],[4,0,1,7],[1,2,1,1],[2,2,1,2],[0,3,2,1],[0,4,1,2],[1,4,2,1],[1,5,3,1],[0,6,2,2],[2,6,2,1],[2,7,3,1],[0,8,5,1]],[[0,0,3,1],[3,0,1,3],[4,0,1,4],[0,1,2,1],[2,1,1,2],[0,2,1,5],[1,2,1,4],[2,3,2,1],[2,4,3,2],[1,6,3,1],[4,6,1,3],[0,7,4,2]],[[0,0,3,1],[3,0,2,2],[0,1,2,2],[2,1,1,4],[3,2,1,3],[4,2,1,5],[0,3,1,4],[1,3,1,2],[1,5,3,1],[1,6,1,1],[2,6,1,3],[3,6,1,1],[0,7,2,2],[3,7,2,2]],[[0,0,3,1],[3,0,1,4],[4,0,1,6],[0,1,2,2],[2,1,1,3],[0,3,1,4],[1,3,1,3],[2,4,2,2],[1,6,2,1],[3,6,2,2],[0,7,3,1],[0,8,5,1]],[[0,0,1,4],[1,0,2,2],[3,0,2,1],[3,1,1,4],[4,1,1,7],[1,2,1,2],[2,2,1,3],[0,4,2,2],[2,5,2,3],[0,6,1,3],[1,6,1,2],[1,8,4,1]],[[0,0,2,1],[2,0,1,4],[3,0,1,5],[4,0,1,8],[0,1,1,4],[1,1,1,3],[1,4,2,1],[0,5,2,2],[2,5,2,3],[0,7,1,2],[1,7,1,1],[1,8,4,1]],[[0,0,3,1],[3,0,1,4],[4,0,1,5],[0,1,2,2],[2,1,1,3],[0,3,1,3],[1,3,1,2],[2,4,2,1],[1,5,2,1],[3,5,2,3],[0,6,3,2],[0,8,5,1]],[[0,0,1,3],[1,0,4,1],[1,1,3,1],[4,1,1,5],[1,2,1,1],[2,2,1,3],[3,2,1,4],[0,3,2,2],[0,5,1,3],[1,5,2,1],[1,6,1,2],[2,6,3,3],[0,8,2,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,3],[1,1,2,1],[3,1,1,2],[1,2,1,1],[2,2,1,4],[0,3,2,2],[3,3,2,3],[0,5,1,4],[1,5,1,3],[2,6,3,2],[1,8,4,1]],[[0,0,2,1],[2,0,2,2],[4,0,1,3],[0,1,1,4],[1,1,1,3],[2,2,1,2],[3,2,1,1],[3,3,2,3],[1,4,2,1],[0,5,3,2],[3,6,1,1],[4,6,1,3],[0,7,4,2]],[[0,0,2,2],[2,0,3,1],[2,1,2,1],[4,1,1,3],[0,2,4,1],[0,3,1,4],[1,3,3,1],[1,4,2,2],[3,4,2,1],[3,5,1,1],[4,5,1,4],[1,6,3,1],[0,7,4,2]],[[0,0,1,3],[1,0,4,1],[1,1,3,1],[4,1,1,4],[1,2,2,1],[3,2,1,3],[0,3,3,1],[0,4,2,1],[2,4,1,2],[0,5,1,4],[1,5,1,2],[3,5,2,1],[2,6,3,1],[1,7,4,2]],[[0,0,2,2],[2,0,1,3],[3,0,2,2],[0,2,1,3],[1,2,1,1],[3,2,1,2],[4,2,1,5],[1,3,2,1],[1,4,3,1],[0,5,4,1],[0,6,2,2],[2,6,2,1],[2,7,3,1],[0,8,5,1]],[[0,0,1,3],[1,0,4,1],[1,1,1,2],[2,1,3,1],[2,2,1,4],[3,2,2,2],[0,3,2,1],[0,4,1,4],[1,4,1,3],[3,4,1,2],[4,4,1,3],[2,6,2,1],[1,7,4,1],[0,8,5,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,4],[1,1,2,2],[3,1,1,3],[0,3,2,2],[2,3,1,3],[3,4,2,2],[0,5,1,4],[1,5,1,3],[2,6,3,1],[2,7,1,1],[3,7,2,2],[1,8,2,1]]],"8x8":[[[0,0,1,5],[1,0,5,1],[6,0,1,3],[7,0,1,5],[1,1,1,4],[2,1,1,5],[3,1,3,1],[3,2,1,3],[4,2,2,1],[4,3,3,2],[0,5,2,2],[3,5,5,1],[2,6,6,1],[0,7,8,1]],[[0,0,2,4],[2,0,3,1],[5,0,3,3],[2,1,2,3],[4,1,1,2],[4,3,4,1],[0,4,4,2],[4,4,1,3],[5,4,3,2],[0,6,2,2],[2,6,2,1],[5,6,1,1],[6,6,2,2],[2,7,4,1]],[[0,0,3,2],[3,0,1,4],[4,0,2,2],[6,0,2,4],[0,2,2,3],[2,2,1,2],[4,2,1,4],[5,2,1,2],[2,4,2,1],[5,4,3,2],[0,5,3,2],[3,5,1,1],[3,6,5,1],[0,7,8,1]],[[0,0,3,1],[3,0,2,5],[5,0,2,1],[7,0,1,4],[0,1,2,5],[2,1,1,4],[5,1,1,5],[6,1,1,3],[6,4,2,1],[2,5,3,1],[6,5,1,2],[7,5,1,3],[0,6,6,1],[0,7,7,1]],[[0,0,2,3],[2,0,4,2],[6,0,2,1],[6,1,1,1],[7,1,1,2],[2,2,5,1],[0,3,6,1],[6,3,2,3],[0,4,3,2],[3,4,3,3],[0,6,2,2],[2,6,1,1],[6,6,1,1],[7,6,1,2],[2,7,5,1]],[[0,0,2,3],[2,0,4,2],[6,0,2,3],[2,2,1,1],[3,2,1,2],[4,2,2,1],[0,3,3,1],[4,3,4,1],[0,4,2,3],[2,4,4,1],[6,4,2,4],[2,5,2,2],[4,5,2,3],[0,7,4,1]],[[0,0,5,1],[5,0,1,3],[6,0,1,5],[7,0,1,6],[0,1,2,1],[2,1,3,2],[0,2,1,4],[1,2,1,1],[1,3,5,2],[1,5,1,1],[2,5,3,3],[5,5,2,1],[0,6,2,2],[5,6,3,2]],[[0,0,4,2],[4,0,4,1],[4,1,1,1],[5,1,1,2],[6,1,2,3],[0,2,2,4],[2,2,3,1],[2,3,2,3],[4,3,2,1],[4,4,1,3],[5,4,3,2],[0,6,4,2],[5,6,1,1],[6,6,2,2],[4,7,2,1]],[[0,0,4,1],[4,0,3,2],[7,0,1,3],[0,1,2,3],[2,1,2,2],[4,2,1,4],[5,2,2,1],[2,3,1,1],[3,3,1,3],[5,3,3,2],[0,4,3,2],[5,5,2,1],[7,5,1,3],[0,6,7,2]],[[0,0,2,2],[2,0,2,4],[4,0,3,2],[7,0,1,4],[0,2,1,3],[1,2,1,2],[4,2,1,4],[5,2,2,2],[1,4,3,1],[5,4,3,2],[0,5,2,2],[2,5,2,1],[2,6,6,1],[0,7,8,1]],[[0,0,1,3],[1,0,5,1],[6,0,2,2],[1,1,2,2],[3,1,3,1],[3,2,5,1],[0,3,3,1],[3,3,3,2],[6,3,2,3],[0,4,1,3],[1,4,2,1],[1,5,5,1],[1,6,2,1],[3,6,5,2],[0,7,3,1]],[[0,0,3,1],[3,0,1,5],[4,0,3,1],[7,0,1,4],[0,1,1,5],[1,1,2,4],[4,1,1,5],[5,1,2,3],[5,4,3,1],[1,5,3,1],[5,5,2,2],[7,5,1,3],[0,6,5,1],[0,7,7,1]],[[0,0,2,3],[2,0,2,2],[4,0,1,4],[5,0,3,1],[5,1,1,4],[6,1,2,3],[2,2,1,3],[3,2,1,2],[0,3,1,5],[1,3,1,2],[3,4,2,1],[6,4,1,1],[7,4,1,4],[1,5,6,3]],[[0,0,1,5],[1,0,3,2],[4,0,1,4],[5,0,2,2],[7,0,1,6],[1,2,1,3],[2,2,1,6],[3,2,1,2],[5,2,1,5],[6,2,1,4],[3,4,2,3],[0,5,2,3],[6,6,2,1],[3,7,5,1]],[[0,0,2,2],[2,0,6,1],[2,1,4,1],[6,1,2,3],[0,2,3,2],[3,2,1,5],[4,2,1,4],[5,2,1,2],[0,4,1,4],[1,4,2,3],[5,4,2,2],[7,4,1,3],[4,6,3,1],[1,7,7,1]],[[0,0,1,5],[1,0,5,1],[6,0,2,2],[1,1,4,1],[5,1,1,5],[1,2,3,2],[4,2,1,4],[6,2,1,4],[7,2,1,5],[1,4,2,1],[3,4,1,4],[0,5,3,3],[4,6,3,1],[4,7,4,1]],[[0,0,1,3],[1,0,2,2],[3,0,1,4],[4,0,1,3],[5,0,2,2],[7,0,1,4],[1,2,1,1],[2,2,1,5],[5,2,1,1],[6,2,1,2],[0,3,2,4],[4,3,2,1],[3,4,3,3],[6,4,2,4],[0,7,6,1]],[[0,0,1,5],[1,0,3,1],[4,0,1,3],[5,0,2,2],[7,0,1,4],[1,1,1,3],[2,1,2,2],[5,2,1,5],[6,2,1,2],[2,3,3,1],[1,4,4,1],[6,4,2,3],[0,5,2,3],[2,5,3,2],[2,7,6,1]],[[0,0,4,1],[4,0,1,4],[5,0,2,3],[7,0,1,4],[0,1,2,2],[2,1,1,6],[3,1,1,3],[0,3,1,5],[1,3,1,4],[5,3,1,4],[6,3,1,1],[3,4,2,4],[6,4,2,3],[1,7,2,1],[5,7,3,1]],[[0,0,5,1],[5,0,2,3],[7,0,1,4],[0,1,1,4],[1,1,2,2],[3,1,1,4],[4,1,1,2],[1,3,1,2],[2,3,1,4],[4,3,2,2],[6,3,1,1],[6,4,2,3],[0,5,2,3],[3,5,3,2],[2,7,6,1]],[[0,0,1,5],[1,0,2,2],[3,0,4,1],[7,0,1,4],[3,1,1,3],[4,1,2,2],[6,1,1,3],[1,2,1,3],[2,2,1,5],[4,3,1,1],[5,3,1,2],[3,4,2,3],[6,4,2,1],[0,5,2,3],[5,5,3,2],[2,7,6,1]],[[0,0,5,1],[5,0,1,3],[6,0,2,2],[0,1,2,2],[2,1,1,4],[3,1,2,2],[6,2,1,3],[7,2,1,4],[0,3,1,3],[1,3,1,2],[3,3,3,2],[1,5,3,1],[4,5,1,3],[5,5,2,1],[0,6,4,2],[5,6,3,2]],[[0,0,1,4],[1,0,2,2],[3,0,4,1],[7,0,1,4],[3,1,1,4],[4,1,2,2],[6,1,1,3],[1,2,1,2],[2,2,1,5],[4,3,1,2],[5,3,1,3],[0,4,2,3],[6,4,2,2],[3,5,2,3],[5,6,3,2],[0,7,3,1]],[[0,0,4,1],[4,0,2,2],[6,0,2,3],[0,1,2,2],[2,1,1,4],[3,1,1,3],[4,2,1,2],[5,2,1,4],[0,3,1,4],[1,3,1,2],[6,3,1,4],[7,3,1,5],[3,4,2,2],[1,5,2,2],[3,6,3,1],[0,7,7,1]]],"7x8":[[[0,0,5,1],[5,0,1,2],[6,0,1,3],[0,1,1,2],[1,1,4,1],[1,2,5,1],[0,3,5,2],[5,3,2,3],[0,5,3,1],[3,5,2,2],[0,6,1,2],[1,6,2,1],[5,6,1,1],[6,6,1,2],[1,7,5,1]],[[0,0,1,4],[1,0,1,3],[2,0,3,2],[5,0,2,4],[2,2,2,1],[4,2,1,2],[1,3,3,1],[0,4,2,2],[2,4,2,3],[4,4,3,2],[0,6,1,2],[1,6,1,1],[4,6,1,1],[5,6,2,2],[1,7,4,1]],[[0,0,4,1],[4,0,1,2],[5,0,2,3],[0,1,1,2],[1,1,3,1],[1,2,4,1],[0,3,4,1],[4,3,3,3],[0,4,2,2],[2,4,2,3],[0,6,1,2],[1,6,1,1],[4,6,1,1],[5,6,2,2],[1,7,4,1]],[[0,0,1,3],[1,0,3,1],[4,0,1,3],[5,0,1,6],[6,0,1,7],[1,1,2,1],[3,1,1,2],[1,2,1,1],[2,2,1,4],[0,3,2,3],[3,3,2,3],[0,6,3,2],[3,6,3,1],[3,7,4,1]],[[0,0,1,4],[1,0,6,1],[1,1,3,2],[4,1,3,1],[4,2,2,2],[6,2,1,3],[1,3,2,1],[3,3,1,4],[0,4,3,3],[4,4,1,2],[5,4,1,1],[5,5,2,1],[4,6,3,2],[0,7,4,1]],[[0,0,2,2],[2,0,3,1],[5,0,2,3],[2,1,1,1],[3,1,2,2],[0,2,3,2],[3,3,4,2],[0,4,2,2],[2,4,1,1],[2,5,3,1],[5,5,2,2],[0,6,3,2],[3,6,2,1],[3,7,4,1]],[[0,0,2,2],[2,0,2,1],[4,0,3,3],[2,1,1,1],[3,1,1,2],[0,2,3,2],[3,3,4,2],[0,4,2,2],[2,4,1,1],[2,5,2,1],[4,5,3,2],[0,6,3,2],[3,6,1,1],[3,7,4,1]],[[0,0,1,3],[1,0,3,2],[4,0,2,4],[6,0,1,7],[1,2,1,1],[2,2,2,2],[0,3,2,1],[0,4,1,3],[1,4,5,2],[1,6,1,1],[2,6,2,2],[4,6,2,1],[0,7,2,1],[4,7,3,1]],[[0,0,4,2],[4,0,2,3],[6,0,1,4],[0,2,3,1],[3,2,1,3],[0,3,1,4],[1,3,2,2],[4,3,1,4],[5,3,1,1],[5,4,2,2],[1,5,3,2],[5,6,1,1],[6,6,1,2],[0,7,6,1]],[[0,0,3,2],[3,0,4,1],[3,1,1,1],[4,1,1,2],[5,1,2,4],[0,2,1,4],[1,2,3,1],[1,3,2,3],[3,3,2,2],[3,5,1,2],[4,5,3,1],[0,6,3,2],[4,6,1,1],[5,6,2,2],[3,7,2,1]],[[0,0,2,3],[2,0,4,1],[6,0,1,4],[2,1,3,2],[5,1,1,3],[0,3,3,1],[3,3,1,3],[4,3,1,1],[0,4,2,3],[2,4,1,2],[4,4,3,2],[2,6,4,1],[6,6,1,2],[0,7,6,1]],[[0,0,2,2],[2,0,3,1],[5,0,2,2],[2,1,1,1],[3,1,1,3],[4,1,1,1],[0,2,3,2],[4,2,3,2],[0,4,2,3],[2,4,3,2],[5,4,2,4],[2,6,2,1],[4,6,1,2],[0,7,4,1]],[[0,0,3,1],[3,0,1,4],[4,0,2,2],[6,0,1,5],[0,1,1,5],[1,1,2,3],[4,2,1,5],[5,2,1,3],[1,4,3,1],[1,5,2,1],[3,5,1,3],[5,5,2,2],[0,6,3,2],[4,7,3,1]],[[0,0,1,4],[1,0,2,2],[3,0,4,1],[3,1,1,5],[4,1,1,3],[5,1,2,2],[1,2,1,2],[2,2,1,5],[5,3,1,1],[6,3,1,4],[0,4,2,4],[4,4,2,2],[3,6,3,1],[2,7,5,1]],[[0,0,1,3],[1,0,4,1],[5,0,1,4],[6,0,1,5],[1,1,3,1],[4,1,1,2],[1,2,1,1],[2,2,1,5],[3,2,1,1],[0,3,2,4],[3,3,2,1],[3,4,3,1],[3,5,4,2],[0,7,7,1]],[[0,0,2,2],[2,0,5,1],[2,1,1,3],[3,1,1,4],[4,1,2,2],[6,1,1,6],[0,2,1,3],[1,2,1,2],[4,3,1,3],[5,3,1,4],[1,4,2,1],[0,5,4,1],[0,6,5,1],[0,7,7,1]],[[0,0,4,1],[4,0,2,2],[6,0,1,4],[0,1,1,4],[1,1,1,3],[2,1,2,1],[2,2,4,1],[2,3,2,1],[4,3,1,3],[5,3,1,1],[1,4,3,1],[5,4,2,3],[0,5,4,1],[0,6,5,1],[0,7,7,1]],[[0,0,1,4],[1,0,1,3],[2,0,2,2],[4,0,2,1],[6,0,1,5],[4,1,1,3],[5,1,1,4],[2,2,1,1],[3,2,1,2],[1,3,2,1],[0,4,2,3],[2,4,3,2],[5,5,2,1],[2,6,5,1],[0,7,7,1]],[[0,0,2,2],[2,0,1,3],[3,0,4,1],[3,1,2,2],[5,1,2,1],[0,2,1,6],[1,2,1,5],[5,2,1,4],[6,2,1,6],[2,3,2,1],[4,3,1,3],[2,4,1,3],[3,4,1,4],[4,6,2,2],[1,7,2,1]],[[0,0,1,4],[1,0,3,1],[4,0,1,5],[5,0,2,2],[1,1,1,3],[2,1,1,5],[3,1,1,6],[5,2,1,3],[6,2,1,4],[0,4,2,2],[4,5,2,1],[0,6,1,2],[1,6,2,1],[4,6,3,2],[1,7,3,1]],[[0,0,1,4],[1,0,1,3],[2,0,4,1],[6,0,1,3],[2,1,2,2],[4,1,1,4],[5,1,1,2],[1,3,3,1],[5,3,2,1],[0,4,2,2],[2,4,2,1],[5,4,1,2],[6,4,1,3],[2,5,3,1],[0,6,6,1],[0,7,7,1]],[[0,0,2,2],[2,0,1,3],[3,0,4,1],[3,1,1,3],[4,1,1,4],[5,1,2,3],[0,2,1,3],[1,2,1,1],[1,3,2,1],[1,4,3,1],[5,4,1,2],[6,4,1,3],[0,5,3,2],[3,5,2,1],[3,6,3,1],[0,7,7,1]],[[0,0,4,1],[4,0,2,2],[6,0,1,3],[0,1,1,3],[1,1,2,2],[3,1,1,3],[4,2,1,2],[5,2,1,1],[1,3,1,1],[2,3,1,4],[5,3,2,1],[0,4,2,3],[3,4,4,1],[3,5,3,2],[6,5,1,3],[0,7,6,1]],[[0,0,1,3],[1,0,4,1],[5,0,1,2],[6,0,1,3],[1,1,1,2],[2,1,1,4],[3,1,1,3],[4,1,1,1],[4,2,2,1],[0,3,2,2],[4,3,3,1],[3,4,2,3],[5,4,2,4],[0,5,1,3],[1,5,2,2],[1,7,4,1]]],"7x9":[[[0,0,2,2],[2,0,1,3],[3,0,3,1],[6,0,1,3],[3,1,1,5],[4,1,2,2],[0,2,1,6],[1,2,1,1],[1,3,2,2],[4,3,3,1],[4,4,1,4],[5,4,2,5],[1,5,1,3],[2,5,1,1],[2,6,2,2],[0,8,5,1]],[[0,0,1,5],[1,0,3,1],[4,0,1,4],[5,0,2,2],[1,1,1,4],[2,1,2,2],[5,2,1,4],[6,2,1,5],[2,3,1,5],[3,3,1,1],[3,4,2,2],[0,5,2,4],[3,6,3,1],[3,7,4,1],[2,8,5,1]],[[0,0,5,1],[5,0,2,2],[0,1,2,2],[2,1,1,5],[3,1,1,4],[4,1,1,3],[5,2,1,2],[6,2,1,4],[0,3,1,5],[1,3,1,3],[4,4,2,1],[3,5,2,3],[5,5,1,1],[1,6,2,2],[5,6,2,2],[0,8,7,1]],[[0,0,3,1],[3,0,3,2],[6,0,1,3],[0,1,2,2],[2,1,1,4],[3,2,2,2],[5,2,1,1],[0,3,1,6],[1,3,1,5],[5,3,2,1],[3,4,4,1],[2,5,2,3],[4,5,3,4],[1,8,3,1]],[[0,0,2,2],[2,0,3,1],[5,0,1,4],[6,0,1,6],[2,1,1,4],[3,1,1,5],[4,1,1,3],[0,2,1,6],[1,2,1,3],[4,4,2,2],[1,5,2,2],[3,6,4,1],[1,7,4,1],[5,7,2,2],[0,8,5,1]],[[0,0,1,3],[1,0,4,1],[5,0,1,4],[6,0,1,6],[1,1,2,2],[3,1,2,1],[3,2,1,5],[4,2,1,2],[0,3,2,3],[2,3,1,4],[4,4,2,2],[0,6,1,3],[1,6,1,1],[4,6,3,3],[1,7,3,2]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,1,3],[5,0,2,2],[1,2,1,2],[2,2,1,4],[5,2,1,1],[6,2,1,4],[4,3,2,1],[0,4,2,2],[3,4,3,1],[3,5,2,4],[5,5,1,1],[0,6,3,3],[5,6,2,3]],[[0,0,2,2],[2,0,5,1],[2,1,1,4],[3,1,2,2],[5,1,1,4],[6,1,1,7],[0,2,1,4],[1,2,1,3],[3,3,1,5],[4,3,1,2],[1,5,2,1],[4,5,2,3],[0,6,3,2],[0,8,7,1]],[[0,0,4,1],[4,0,1,5],[5,0,2,2],[0,1,2,2],[2,1,1,4],[3,1,1,7],[5,2,1,3],[6,2,1,5],[0,3,1,4],[1,3,1,2],[1,5,2,2],[4,5,2,2],[0,7,3,2],[4,7,3,1],[3,8,4,1]],[[0,0,1,5],[1,0,2,2],[3,0,1,3],[4,0,1,5],[5,0,1,6],[6,0,1,9],[1,2,1,3],[2,2,1,1],[2,3,2,2],[0,5,2,2],[2,5,3,1],[2,6,2,1],[4,6,2,3],[0,7,4,2]],[[0,0,2,2],[2,0,1,4],[3,0,1,5],[4,0,1,6],[5,0,2,3],[0,2,1,4],[1,2,1,2],[5,3,1,5],[6,3,1,6],[1,4,2,1],[1,5,3,1],[0,6,2,3],[2,6,3,2],[2,8,4,1]],[[0,0,4,1],[4,0,1,5],[5,0,2,3],[0,1,1,4],[1,1,2,3],[3,1,1,4],[5,3,1,4],[6,3,1,5],[1,4,1,1],[2,4,1,3],[0,5,2,2],[3,5,2,2],[0,7,6,1],[0,8,7,1]],[[0,0,3,2],[3,0,1,4],[4,0,3,1],[4,1,2,3],[6,1,1,4],[0,2,1,4],[1,2,2,2],[1,4,3,1],[4,4,1,5],[5,4,1,1],[1,5,2,1],[3,5,1,4],[5,5,2,4],[0,6,3,3]],[[0,0,4,1],[4,0,1,4],[5,0,2,1],[0,1,1,4],[1,1,3,2],[5,1,1,5],[6,1,1,6],[1,3,1,2],[2,3,1,5],[3,3,1,1],[3,4,2,2],[0,5,2,3],[3,6,3,1],[3,7,4,1],[0,8,7,1]],[[0,0,2,2],[2,0,4,1],[6,0,1,3],[2,1,1,6],[3,1,1,4],[4,1,1,3],[5,1,1,2],[0,2,1,6],[1,2,1,5],[5,3,2,1],[4,4,2,1],[6,4,1,5],[3,5,3,2],[1,7,5,1],[0,8,6,1]],[[0,0,2,2],[2,0,4,1],[6,0,1,5],[2,1,1,4],[3,1,2,2],[5,1,1,3],[0,2,1,4],[1,2,1,3],[3,3,1,4],[4,3,1,1],[4,4,2,1],[1,5,2,1],[4,5,3,2],[0,6,3,3],[3,7,4,2]],[[0,0,2,2],[2,0,4,1],[6,0,1,4],[2,1,1,4],[3,1,2,2],[5,1,1,3],[0,2,1,7],[1,2,1,6],[3,3,1,2],[4,3,1,4],[5,4,2,3],[2,5,2,2],[2,7,4,1],[6,7,1,2],[1,8,5,1]],[[0,0,1,4],[1,0,2,2],[3,0,4,1],[3,1,2,3],[5,1,2,2],[1,2,1,2],[2,2,1,3],[5,3,1,4],[6,3,1,5],[0,4,2,2],[3,4,1,1],[4,4,1,2],[2,5,2,1],[0,6,5,1],[0,7,6,1],[0,8,7,1]],[[0,0,1,6],[1,0,1,4],[2,0,3,1],[5,0,1,5],[6,0,1,7],[2,1,2,2],[4,1,1,4],[2,3,1,1],[3,3,1,3],[1,4,2,1],[1,5,1,1],[2,5,1,4],[4,5,2,1],[0,6,2,3],[3,6,3,1],[3,7,4,2]],[[0,0,2,2],[2,0,4,1],[6,0,1,4],[2,1,1,5],[3,1,1,4],[4,1,2,2],[0,2,1,6],[1,2,1,4],[4,3,1,2],[5,3,1,1],[5,4,2,2],[3,5,2,1],[1,6,6,1],[1,7,4,1],[5,7,2,2],[0,8,5,1]],[[0,0,1,5],[1,0,1,4],[2,0,2,2],[4,0,1,4],[5,0,2,2],[2,2,1,2],[3,2,1,5],[5,2,1,2],[6,2,1,4],[1,4,2,1],[4,4,2,2],[0,5,2,3],[2,5,1,2],[4,6,3,2],[2,7,2,1],[0,8,7,1]]],"6x10":[[[0,0,4,1],[4,0,2,2],[0,1,2,2],[2,1,1,4],[3,1,1,3],[4,2,1,2],[5,2,1,5],[0,3,1,4],[1,3,1,2],[3,4,2,3],[1,5,2,1],[1,6,1,1],[2,6,1,4],[0,7,2,3],[3,7,3,3]],[[0,0,1,3],[1,0,4,1],[5,0,1,3],[1,1,1,2],[2,1,2,4],[4,1,1,2],[0,3,2,2],[4,3,2,2],[0,5,1,3],[1,5,4,2],[5,5,1,5],[1,7,3,1],[4,7,1,3],[0,8,4,2]],[[0,0,2,4],[2,0,1,3],[3,0,2,1],[5,0,1,4],[3,1,1,2],[4,1,1,3],[2,3,2,1],[0,4,3,1],[3,4,1,3],[4,4,2,1],[0,5,2,5],[2,5,1,2],[4,5,1,2],[5,5,1,5],[2,7,3,3]],[[0,0,3,4],[3,0,3,2],[3,2,1,2],[4,2,1,3],[5,2,1,5],[0,4,2,4],[2,4,2,1],[2,5,1,3],[3,5,2,2],[3,7,1,2],[4,7,2,1],[0,8,3,2],[4,8,1,1],[5,8,1,2],[3,9,2,1]],[[0,0,3,3],[3,0,1,4],[4,0,2,3],[0,3,1,2],[1,3,2,1],[4,3,1,1],[5,3,1,4],[1,4,4,1],[0,5,3,2],[3,5,1,4],[4,5,1,2],[0,7,1,3],[1,7,2,2],[4,7,2,3],[1,9,3,1]],[[0,0,2,1],[2,0,1,7],[3,0,2,1],[5,0,1,5],[0,1,1,7],[1,1,1,6],[3,1,1,7],[4,1,1,4],[4,5,2,2],[1,7,2,1],[4,7,1,2],[5,7,1,3],[0,8,4,1],[0,9,5,1]],[[0,0,5,1],[5,0,1,2],[0,1,2,1],[2,1,1,5],[3,1,2,1],[0,2,1,8],[1,2,1,4],[3,2,3,2],[3,4,2,3],[5,4,1,5],[1,6,2,1],[1,7,1,3],[2,7,3,2],[2,9,4,1]],[[0,0,2,3],[2,0,2,2],[4,0,1,5],[5,0,1,8],[2,2,1,1],[3,2,1,2],[0,3,3,1],[0,4,2,3],[2,4,2,1],[2,5,3,2],[0,7,3,2],[3,7,2,1],[3,8,3,1],[0,9,6,1]],[[0,0,2,3],[2,0,1,5],[3,0,3,3],[0,3,1,4],[1,3,1,2],[3,3,1,2],[4,3,2,5],[1,5,3,2],[0,7,2,1],[2,7,1,2],[3,7,1,1],[0,8,1,2],[1,8,1,1],[3,8,3,2],[1,9,2,1]],[[0,0,1,5],[1,0,5,1],[1,1,2,3],[3,1,3,2],[3,3,2,2],[5,3,1,3],[1,4,1,1],[2,4,1,5],[0,5,2,4],[3,5,1,3],[4,5,1,1],[4,6,2,2],[3,8,3,2],[0,9,3,1]],[[0,0,2,3],[2,0,3,1],[5,0,1,2],[2,1,2,2],[4,1,1,1],[4,2,2,1],[0,3,4,1],[4,3,1,3],[5,3,1,4],[0,4,2,5],[2,4,2,2],[2,6,3,1],[2,7,2,2],[4,7,2,3],[0,9,4,1]],[[0,0,2,4],[2,0,3,2],[5,0,1,4],[2,2,1,2],[3,2,1,4],[4,2,1,2],[0,4,3,2],[4,4,2,2],[0,6,2,2],[2,6,3,1],[5,6,1,4],[2,7,2,1],[4,7,1,3],[0,8,4,2]],[[0,0,4,1],[4,0,1,4],[5,0,1,5],[0,1,3,1],[3,1,1,3],[0,2,1,4],[1,2,2,3],[3,4,2,1],[1,5,5,1],[0,6,4,1],[4,6,2,3],[0,7,1,3],[1,7,3,2],[1,9,5,1]],[[0,0,1,4],[1,0,4,1],[5,0,1,4],[1,1,2,3],[3,1,1,4],[4,1,1,3],[0,4,2,2],[2,4,1,3],[4,4,2,1],[3,5,3,2],[0,6,1,4],[1,6,1,3],[2,7,4,2],[1,9,5,1]],[[0,0,1,5],[1,0,1,4],[2,0,2,2],[4,0,1,3],[5,0,1,7],[2,2,1,2],[3,2,1,1],[3,3,2,2],[1,4,2,1],[0,5,2,3],[2,5,3,2],[2,7,2,1],[4,7,2,3],[0,8,4,2]],[[0,0,2,3],[2,0,1,4],[3,0,1,3],[4,0,2,2],[4,2,1,1],[5,2,1,5],[0,3,1,5],[1,3,1,4],[3,3,2,1],[2,4,3,3],[1,7,3,1],[4,7,2,2],[0,8,4,1],[0,9,6,1]],[[0,0,1,3],[1,0,4,1],[5,0,1,6],[1,1,2,2],[3,1,1,3],[4,1,1,4],[0,3,2,2],[2,3,1,1],[2,4,2,1],[0,5,5,1],[0,6,4,1],[4,6,2,2],[0,7,2,3],[2,7,2,1],[2,8,4,2]],[[0,0,2,2],[2,0,1,4],[3,0,3,1],[3,1,2,2],[5,1,1,5],[0,2,1,4],[1,2,1,3],[3,3,1,1],[4,3,1,3],[2,4,2,1],[1,5,2,1],[3,5,1,4],[0,6,3,3],[4,6,2,3],[0,9,6,1]],[[0,0,4,1],[4,0,2,2],[0,1,1,5],[1,1,3,1],[1,2,4,1],[5,2,1,4],[1,3,2,2],[3,3,1,5],[4,3,1,3],[1,5,1,1],[2,5,1,3],[0,6,2,2],[4,6,2,3],[0,8,4,1],[0,9,6,1]],[[0,0,4,1],[4,0,2,2],[0,1,2,2],[2,1,1,4],[3,1,1,6],[4,2,1,6],[5,2,1,7],[0,3,1,4],[1,3,1,2],[1,5,2,2],[0,7,2,3],[2,7,2,1],[2,8,1,2],[3,8,2,1],[3,9,3,1]],[[0,0,2,2],[2,0,4,1],[2,1,2,2],[4,1,1,5],[5,1,1,6],[0,2,1,3],[1,2,1,2],[2,3,1,1],[3,3,1,3],[1,4,2,1],[0,5,3,1],[0,6,2,2],[2,6,3,1],[2,7,1,1],[3,7,3,3],[0,8,3,2]],[[0,0,1,4],[1,0,2,2],[3,0,1,5],[4,0,2,2],[1,2,1,2],[2,2,1,3],[4,2,1,3],[5,2,1,6],[0,4,2,2],[2,5,3,1],[0,6,1,4],[1,6,4,1],[1,7,2,2],[3,7,2,1],[3,8,3,1],[1,9,5,1]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,2,3],[1,2,1,2],[2,2,1,3],[4,3,1,1],[5,3,1,5],[0,4,2,1],[3,4,2,2],[0,5,1,5],[1,5,2,2],[3,6,1,1],[4,6,1,2],[1,7,3,1],[1,8,5,2]],[[0,0,5,1],[5,0,1,3],[0,1,1,3],[1,1,2,2],[3,1,1,5],[4,1,1,2],[1,3,1,1],[2,3,1,4],[4,3,2,2],[0,4,2,2],[4,5,1,1],[5,5,1,5],[0,6,1,4],[1,6,1,1],[3,6,2,4],[1,7,2,3]]],"9x9":[[[0,0,5,1],[5,0,2,2],[7,0,1,4],[8,0,1,5],[0,1,2,2],[2,1,1,3],[3,1,1,6],[4,1,1,5],[5,2,1,4],[6,2,1,2],[0,3,1,4],[1,3,1,1],[1,4,2,3],[6,4,2,1],[6,5,1,2],[7,5,2,4],[4,6,2,1],[0,7,7,2]],[[0,0,3,2],[3,0,1,3],[4,0,4,1],[8,0,1,3],[4,1,1,5],[5,1,3,2],[0,2,1,6],[1,2,2,1],[1,3,3,2],[5,3,4,1],[5,4,2,4],[7,4,2,5],[1,5,2,3],[3,5,1,1],[3,6,2,2],[0,8,7,1]],[[0,0,1,4],[1,0,2,2],[3,0,2,4],[5,0,1,3],[6,0,3,2],[1,2,1,2],[2,2,1,4],[6,2,1,1],[7,2,2,4],[5,3,2,1],[0,4,2,2],[3,4,4,1],[3,5,3,4],[6,5,1,1],[0,6,3,3],[6,6,3,3]],[[0,0,4,2],[4,0,1,3],[5,0,3,1],[8,0,1,3],[5,1,1,5],[6,1,2,2],[0,2,2,6],[2,2,2,1],[2,3,3,2],[6,3,3,1],[6,4,1,4],[7,4,2,5],[2,5,2,3],[4,5,1,1],[4,6,2,2],[0,8,7,1]],[[0,0,2,4],[2,0,2,2],[4,0,1,4],[5,0,1,3],[6,0,3,2],[2,2,1,2],[3,2,1,4],[6,2,1,1],[7,2,2,4],[5,3,2,1],[0,4,3,2],[4,4,3,1],[4,5,2,4],[6,5,1,1],[0,6,4,3],[6,6,3,3]],[[0,0,7,1],[7,0,2,2],[0,1,2,2],[2,1,2,5],[4,1,2,4],[6,1,1,3],[7,2,1,2],[8,2,1,4],[0,3,1,5],[1,3,1,3],[6,4,2,1],[4,5,3,3],[7,5,1,1],[1,6,3,2],[7,6,2,2],[0,8,9,1]],[[0,0,2,2],[2,0,1,3],[3,0,5,1],[8,0,1,3],[3,1,1,5],[4,1,4,2],[0,2,1,6],[1,2,1,1],[1,3,2,2],[4,3,5,1],[4,4,2,4],[6,4,3,5],[1,5,1,3],[2,5,1,1],[2,6,2,2],[0,8,6,1]],[[0,0,7,1],[7,0,2,2],[0,1,4,2],[4,1,1,5],[5,1,1,4],[6,1,1,3],[7,2,1,2],[8,2,1,4],[0,3,2,5],[2,3,2,3],[6,4,2,1],[5,5,2,3],[7,5,1,1],[2,6,3,2],[7,6,2,2],[0,8,9,1]],[[0,0,4,2],[4,0,1,3],[5,0,3,1],[8,0,1,3],[5,1,1,5],[6,1,2,2],[0,2,1,6],[1,2,3,1],[1,3,4,2],[6,3,3,1],[6,4,1,4],[7,4,2,5],[1,5,3,3],[4,5,1,1],[4,6,2,2],[0,8,7,1]],[[0,0,2,2],[2,0,5,1],[7,0,2,3],[2,1,2,2],[4,1,3,1],[0,2,1,6],[1,2,1,3],[4,2,1,6],[5,2,1,5],[6,2,1,1],[2,3,1,2],[3,3,1,5],[6,3,3,4],[1,5,2,3],[5,7,4,2],[0,8,5,1]],[[0,0,1,5],[1,0,1,4],[2,0,2,3],[4,0,5,1],[4,1,1,5],[5,1,2,3],[7,1,1,4],[8,1,1,5],[2,3,1,1],[3,3,1,3],[1,4,2,1],[5,4,1,2],[6,4,1,1],[0,5,3,4],[6,5,2,1],[3,6,6,3]],[[0,0,5,1],[5,0,2,2],[7,0,2,3],[0,1,1,6],[1,1,3,2],[4,1,1,3],[5,2,1,5],[6,2,1,4],[1,3,1,4],[2,3,2,1],[7,3,1,3],[8,3,1,5],[2,4,3,3],[6,6,2,2],[0,7,6,1],[0,8,9,1]],[[0,0,1,4],[1,0,5,1],[6,0,1,4],[7,0,1,5],[8,0,1,6],[1,1,2,2],[3,1,1,5],[4,1,2,3],[1,3,1,1],[2,3,1,2],[0,4,2,1],[4,4,3,1],[0,5,3,3],[4,5,4,1],[3,6,6,2],[0,8,9,1]],[[0,0,5,1],[5,0,2,2],[7,0,1,5],[8,0,1,7],[0,1,2,3],[2,1,2,2],[4,1,1,6],[5,2,1,5],[6,2,1,3],[2,3,1,2],[3,3,1,5],[0,4,1,5],[1,4,1,1],[1,5,2,4],[6,5,2,2],[4,7,5,1],[3,8,6,1]],[[0,0,6,1],[6,0,1,5],[7,0,2,2],[0,1,1,5],[1,1,4,1],[5,1,1,6],[1,2,2,2],[3,2,1,5],[4,2,1,7],[7,2,1,3],[8,2,1,5],[1,4,1,2],[2,4,1,3],[6,5,2,2],[0,6,2,3],[2,7,2,2],[5,7,4,2]],[[0,0,1,5],[1,0,6,1],[7,0,2,2],[1,1,2,2],[3,1,3,1],[6,1,1,5],[3,2,1,4],[4,2,1,5],[5,2,1,4],[7,2,1,5],[8,2,1,7],[1,3,1,2],[2,3,1,3],[0,5,2,1],[0,6,4,3],[5,6,2,1],[4,7,4,2]],[[0,0,1,5],[1,0,1,3],[2,0,5,1],[7,0,1,5],[8,0,1,6],[2,1,2,2],[4,1,1,5],[5,1,2,3],[1,3,3,2],[5,4,1,3],[6,4,1,1],[0,5,3,2],[3,5,1,1],[6,5,2,1],[3,6,2,1],[6,6,3,3],[0,7,6,2]],[[0,0,1,4],[1,0,5,1],[6,0,2,2],[8,0,1,4],[1,1,2,2],[3,1,1,5],[4,1,2,2],[6,2,1,5],[7,2,1,2],[1,3,1,1],[2,3,1,5],[4,3,1,3],[5,3,1,4],[0,4,2,4],[7,4,2,3],[3,6,2,3],[5,7,4,2],[0,8,3,1]],[[0,0,1,4],[1,0,4,1],[5,0,3,2],[8,0,1,3],[1,1,3,1],[4,1,1,5],[1,2,2,2],[3,2,1,5],[5,2,2,2],[7,2,1,1],[7,3,2,2],[0,4,3,3],[5,4,1,2],[6,4,1,3],[7,5,1,2],[8,5,1,4],[4,6,2,1],[0,7,8,2]],[[0,0,1,5],[1,0,1,4],[2,0,2,2],[4,0,1,4],[5,0,2,2],[7,0,1,3],[8,0,1,5],[2,2,1,2],[3,2,1,4],[5,2,1,2],[6,2,1,1],[6,3,2,2],[1,4,2,1],[4,4,2,3],[0,5,3,1],[6,5,3,4],[0,6,4,1],[0,7,6,2]],[[0,0,1,5],[1,0,4,1],[5,0,1,4],[6,0,1,5],[7,0,2,3],[1,1,1,4],[2,1,3,1],[2,2,1,4],[3,2,1,3],[4,2,1,2],[7,3,1,5],[8,3,1,6],[4,4,2,1],[0,5,2,3],[3,5,2,1],[5,5,2,3],[2,6,3,2],[0,8,8,1]]],"8x9":[[[0,0,2,2],[2,0,1,3],[3,0,3,1],[6,0,2,3],[3,1,1,5],[4,1,2,2],[0,2,1,6],[1,2,1,1],[1,3,2,2],[4,3,4,1],[4,4,1,4],[5,4,3,5],[1,5,1,3],[2,5,1,1],[2,6,2,2],[0,8,5,1]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,1,3],[5,0,3,2],[1,2,1,2],[2,2,1,4],[5,2,2,1],[7,2,1,4],[4,3,3,1],[0,4,2,2],[3,4,4,1],[3,5,2,4],[5,5,2,1],[0,6,3,3],[5,6,3,3]],[[0,0,6,1],[6,0,2,2],[0,1,2,2],[2,1,1,5],[3,1,2,4],[5,1,1,3],[6,2,1,2],[7,2,1,4],[0,3,1,5],[1,3,1,3],[5,4,2,1],[3,5,3,3],[6,5,1,1],[1,6,2,2],[6,6,2,2],[0,8,8,1]],[[0,0,6,1],[6,0,2,2],[0,1,3,2],[3,1,1,5],[4,1,1,4],[5,1,1,3],[6,2,1,2],[7,2,1,4],[0,3,1,5],[1,3,2,3],[5,4,2,1],[4,5,2,3],[6,5,1,1],[1,6,3,2],[6,6,2,2],[0,8,8,1]],[[0,0,3,2],[3,0,1,3],[4,0,3,1],[7,0,1,3],[4,1,1,5],[5,1,2,2],[0,2,2,6],[2,2,1,1],[2,3,2,2],[5,3,3,1],[5,4,1,4],[6,4,2,5],[2,5,1,3],[3,5,1,1],[3,6,2,2],[0,8,6,1]],[[0,0,6,1],[6,0,2,2],[0,1,3,2],[3,1,1,5],[4,1,1,4],[5,1,1,3],[6,2,1,2],[7,2,1,4],[0,3,2,5],[2,3,1,3],[5,4,2,1],[4,5,2,3],[6,5,1,1],[2,6,2,2],[6,6,2,2],[0,8,8,1]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,2,3],[6,0,2,2],[1,2,1,2],[2,2,1,4],[6,2,1,1],[7,2,1,4],[4,3,3,1],[0,4,2,2],[3,4,4,1],[3,5,3,4],[6,5,1,1],[0,6,3,3],[6,6,2,3]],[[0,0,3,2],[3,0,1,3],[4,0,3,1],[7,0,1,3],[4,1,1,5],[5,1,2,2],[0,2,1,6],[1,2,2,1],[1,3,3,2],[5,3,3,1],[5,4,1,4],[6,4,2,5],[1,5,2,3],[3,5,1,1],[3,6,2,2],[0,8,6,1]],[[0,0,1,4],[1,0,3,2],[4,0,1,4],[5,0,1,3],[6,0,2,2],[1,2,1,2],[2,2,2,4],[6,2,1,1],[7,2,1,4],[5,3,2,1],[0,4,2,2],[4,4,3,1],[4,5,2,4],[6,5,1,1],[0,6,4,3],[6,6,2,3]],[[0,0,1,5],[1,0,1,3],[2,0,2,2],[4,0,1,5],[5,0,2,2],[7,0,1,4],[2,2,1,1],[3,2,1,4],[5,2,1,3],[6,2,1,2],[1,3,2,2],[6,4,2,4],[0,5,3,3],[4,5,2,1],[3,6,3,2],[0,8,8,1]],[[0,0,1,4],[1,0,3,2],[4,0,1,4],[5,0,1,5],[6,0,2,2],[1,2,1,2],[2,2,1,5],[3,2,1,2],[6,2,1,5],[7,2,1,6],[0,4,2,3],[3,4,2,1],[3,5,3,2],[0,7,3,2],[3,7,4,1],[3,8,5,1]],[[0,0,2,2],[2,0,5,1],[7,0,1,3],[2,1,2,2],[4,1,1,5],[5,1,1,4],[6,1,1,2],[0,2,1,6],[1,2,1,3],[2,3,1,2],[3,3,1,6],[6,3,2,2],[1,5,2,3],[5,5,3,1],[4,6,4,3],[0,8,3,1]],[[0,0,4,1],[4,0,1,5],[5,0,3,1],[0,1,1,5],[1,1,2,2],[3,1,1,4],[5,1,1,4],[6,1,2,2],[1,3,1,3],[2,3,1,6],[6,3,1,4],[7,3,1,5],[3,5,3,2],[0,6,2,3],[3,7,4,1],[3,8,5,1]],[[0,0,1,5],[1,0,3,1],[4,0,1,5],[5,0,2,2],[7,0,1,4],[1,1,1,4],[2,1,1,5],[3,1,1,4],[5,2,1,4],[6,2,1,2],[6,4,2,1],[0,5,2,2],[3,5,2,1],[6,5,1,2],[7,5,1,4],[2,6,4,1],[0,7,7,2]],[[0,0,1,3],[1,0,2,2],[3,0,1,4],[4,0,3,2],[7,0,1,5],[1,2,1,1],[2,2,1,5],[4,2,1,2],[5,2,1,5],[6,2,1,3],[0,3,2,2],[3,4,2,3],[0,5,1,4],[1,5,1,3],[6,5,2,3],[2,7,4,1],[1,8,7,1]],[[0,0,4,1],[4,0,1,5],[5,0,2,1],[7,0,1,5],[0,1,1,5],[1,1,2,2],[3,1,1,4],[5,1,1,5],[6,1,1,4],[1,3,1,3],[2,3,1,5],[3,5,2,1],[6,5,2,2],[0,6,2,2],[3,6,3,1],[3,7,5,1],[0,8,8,1]],[[0,0,1,5],[1,0,4,1],[5,0,1,3],[6,0,1,4],[7,0,1,6],[1,1,2,2],[3,1,1,5],[4,1,1,2],[1,3,1,2],[2,3,1,3],[4,3,2,1],[4,4,1,5],[5,4,2,2],[0,5,2,3],[2,6,2,2],[5,6,3,3],[0,8,4,1]],[[0,0,2,2],[2,0,4,1],[6,0,2,2],[2,1,2,2],[4,1,1,4],[5,1,1,5],[0,2,1,5],[1,2,1,4],[6,2,1,5],[7,2,1,7],[2,3,1,3],[3,3,1,2],[3,5,2,1],[1,6,2,1],[3,6,1,3],[4,6,2,1],[0,7,3,2],[4,7,3,2]],[[0,0,1,4],[1,0,2,2],[3,0,1,3],[4,0,2,2],[6,0,1,4],[7,0,1,5],[1,2,1,2],[2,2,1,3],[4,2,1,1],[5,2,1,2],[3,3,2,3],[0,4,2,1],[5,4,2,1],[0,5,3,2],[5,5,1,1],[6,5,2,4],[3,6,3,1],[0,7,6,2]],[[0,0,2,2],[2,0,4,1],[6,0,1,4],[7,0,1,5],[2,1,2,2],[4,1,2,1],[0,2,1,3],[1,2,1,1],[4,2,1,5],[5,2,1,2],[1,3,2,2],[3,3,1,4],[5,4,2,1],[0,5,3,2],[5,5,3,1],[5,6,1,1],[6,6,2,3],[0,7,6,2]],[[0,0,2,2],[2,0,4,1],[6,0,2,2],[2,1,1,4],[3,1,2,2],[5,1,1,6],[0,2,1,5],[1,2,1,4],[6,2,1,5],[7,2,1,6],[3,3,1,2],[4,3,1,5],[2,5,2,1],[1,6,2,1],[3,6,1,3],[0,7,3,2],[5,7,2,1],[4,8,4,1]]],"8x10":[[[0,0,2,2],[2,0,1,3],[3,0,3,1],[6,0,2,3],[3,1,1,5],[4,1,2,2],[0,2,1,7],[1,2,1,1],[1,3,2,2],[4,3,4,1],[4,4,1,5],[5,4,3,6],[1,5,1,4],[2,5,1,1],[2,6,2,3],[0,9,5,1]],[[0,0,1,5],[1,0,3,3],[4,0,1,5],[5,0,1,4],[6,0,2,3],[1,3,1,2],[2,3,2,4],[6,3,1,1],[7,3,1,4],[5,4,2,1],[0,5,2,2],[4,5,3,1],[4,6,2,4],[6,6,1,1],[0,7,4,3],[6,7,2,3]],[[0,0,1,5],[1,0,2,3],[3,0,1,5],[4,0,1,4],[5,0,3,3],[1,3,1,2],[2,3,1,4],[5,3,2,1],[7,3,1,4],[4,4,3,1],[0,5,2,2],[3,5,4,1],[3,6,2,4],[5,6,2,1],[0,7,3,3],[5,7,3,3]],[[0,0,6,1],[6,0,2,2],[0,1,3,2],[3,1,1,6],[4,1,1,5],[5,1,1,4],[6,2,1,3],[7,2,1,5],[0,3,1,6],[1,3,2,4],[5,5,2,1],[4,6,2,3],[6,6,1,1],[1,7,3,2],[6,7,2,2],[0,9,8,1]],[[0,0,3,2],[3,0,1,3],[4,0,3,1],[7,0,1,3],[4,1,1,5],[5,1,2,2],[0,2,2,6],[2,2,1,1],[2,3,2,2],[5,3,3,1],[5,4,1,4],[6,4,2,6],[2,5,1,3],[3,5,1,1],[3,6,2,2],[0,8,6,2]],[[0,0,6,1],[6,0,2,2],[0,1,3,3],[3,1,1,6],[4,1,1,5],[5,1,1,4],[6,2,1,3],[7,2,1,5],[0,4,1,5],[1,4,2,3],[5,5,2,1],[4,6,2,3],[6,6,1,1],[1,7,3,2],[6,7,2,2],[0,9,8,1]],[[0,0,6,1],[6,0,2,2],[0,1,2,2],[2,1,1,6],[3,1,2,4],[5,1,1,3],[6,2,1,2],[7,2,1,5],[0,3,1,6],[1,3,1,4],[5,4,2,1],[3,5,3,4],[6,5,1,2],[1,7,2,2],[6,7,2,2],[0,9,8,1]],[[0,0,1,4],[1,0,3,2],[4,0,1,4],[5,0,1,3],[6,0,2,2],[1,2,1,2],[2,2,2,4],[6,2,1,1],[7,2,1,4],[5,3,2,1],[0,4,2,2],[4,4,3,1],[4,5,2,5],[6,5,1,1],[0,6,4,4],[6,6,2,4]],[[0,0,1,5],[1,0,2,3],[3,0,1,5],[4,0,2,4],[6,0,2,3],[1,3,1,2],[2,3,1,4],[6,3,1,1],[7,3,1,4],[4,4,3,1],[0,5,2,2],[3,5,4,1],[3,6,3,4],[6,6,1,1],[0,7,3,3],[6,7,2,3]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,1,3],[5,0,3,2],[1,2,1,2],[2,2,1,4],[5,2,1,1],[6,2,2,4],[4,3,2,1],[0,4,2,2],[3,4,3,1],[3,5,2,5],[5,5,1,1],[0,6,3,4],[5,6,3,4]],[[0,0,1,5],[1,0,2,2],[3,0,1,6],[4,0,1,4],[5,0,2,3],[7,0,1,7],[1,2,1,3],[2,2,1,5],[5,3,1,1],[6,3,1,4],[4,4,2,2],[0,5,2,2],[3,6,3,2],[0,7,3,3],[6,7,2,1],[3,8,5,2]],[[0,0,1,5],[1,0,2,2],[3,0,5,1],[3,1,2,3],[5,1,1,6],[6,1,2,3],[1,2,1,3],[2,2,1,6],[3,4,1,6],[4,4,1,5],[6,4,1,3],[7,4,1,5],[0,5,2,3],[5,7,2,2],[0,8,3,2],[4,9,4,1]],[[0,0,2,2],[2,0,1,4],[3,0,2,3],[5,0,1,2],[6,0,2,1],[6,1,1,1],[7,1,1,7],[0,2,1,6],[1,2,1,5],[5,2,2,3],[3,3,1,1],[4,3,1,2],[2,4,2,3],[4,5,3,3],[1,7,3,1],[0,8,8,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,5],[0,1,1,5],[1,1,3,2],[4,1,1,5],[5,2,1,6],[6,2,1,3],[1,3,2,1],[3,3,1,3],[1,4,1,2],[2,4,1,6],[6,5,2,3],[0,6,2,4],[3,6,2,4],[5,8,3,2]],[[0,0,2,2],[2,0,1,5],[3,0,4,1],[7,0,1,3],[3,1,1,5],[4,1,1,6],[5,1,2,2],[0,2,1,5],[1,2,1,3],[5,3,1,5],[6,3,2,2],[1,5,2,1],[6,5,1,3],[7,5,1,5],[1,6,3,1],[0,7,5,3],[5,8,2,2]],[[0,0,6,1],[6,0,2,3],[0,1,1,4],[1,1,3,2],[4,1,1,5],[5,1,1,4],[1,3,2,2],[3,3,1,5],[6,3,1,2],[7,3,1,4],[0,5,3,2],[5,5,2,1],[4,6,3,1],[0,7,2,3],[2,7,1,1],[4,7,4,3],[2,8,2,2]],[[0,0,5,1],[5,0,1,4],[6,0,2,2],[0,1,2,2],[2,1,1,5],[3,1,1,4],[4,1,1,3],[6,2,1,5],[7,2,1,7],[0,3,1,4],[1,3,1,3],[4,4,2,1],[3,5,3,2],[1,6,2,1],[0,7,4,3],[4,7,3,2],[4,9,4,1]],[[0,0,5,1],[5,0,2,2],[7,0,1,6],[0,1,3,1],[3,1,1,4],[4,1,1,6],[0,2,2,2],[2,2,1,3],[5,2,1,7],[6,2,1,4],[0,4,1,6],[1,4,1,4],[2,5,2,2],[6,6,2,3],[2,7,3,1],[1,8,4,1],[1,9,7,1]],[[0,0,4,1],[4,0,1,4],[5,0,1,5],[6,0,2,2],[0,1,2,2],[2,1,1,6],[3,1,1,3],[6,2,1,3],[7,2,1,5],[0,3,1,7],[1,3,1,4],[3,4,2,2],[5,5,2,2],[3,6,1,4],[4,6,1,2],[1,7,2,3],[5,7,3,1],[4,8,4,2]],[[0,0,2,2],[2,0,1,5],[3,0,1,4],[4,0,2,3],[6,0,1,5],[7,0,1,7],[0,2,1,4],[1,2,1,3],[4,3,1,1],[5,3,1,2],[3,4,2,2],[1,5,2,1],[5,5,2,2],[0,6,4,2],[4,6,1,1],[4,7,2,1],[6,7,2,3],[0,8,6,2]],[[0,0,1,5],[1,0,4,1],[5,0,1,4],[6,0,2,3],[1,1,1,4],[2,1,1,3],[3,1,2,2],[3,3,1,1],[4,3,1,5],[6,3,1,1],[7,3,1,4],[2,4,2,4],[5,4,2,3],[0,5,2,2],[0,7,1,3],[1,7,1,1],[5,7,3,3],[1,8,4,2]],[[0,0,1,4],[1,0,2,2],[3,0,1,5],[4,0,4,1],[4,1,2,2],[6,1,1,4],[7,1,1,6],[1,2,1,2],[2,2,1,3],[4,3,1,5],[5,3,1,2],[0,4,2,2],[2,5,2,3],[5,5,2,2],[0,6,1,4],[1,6,1,2],[5,7,3,3],[1,8,4,2]]],"7x11":[[[0,0,4,1],[4,0,2,2],[6,0,1,4],[0,1,2,2],[2,1,1,4],[3,1,1,5],[4,2,1,4],[5,2,1,2],[0,3,1,6],[1,3,1,2],[5,4,2,2],[1,5,2,3],[3,6,3,1],[6,6,1,5],[3,7,2,1],[5,7,1,2],[1,8,4,1],[0,9,6,2]],[[0,0,2,2],[2,0,2,3],[4,0,1,4],[5,0,2,2],[0,2,1,4],[1,2,1,3],[5,2,1,5],[6,2,1,7],[2,3,1,2],[3,3,1,1],[3,4,2,3],[1,5,2,1],[0,6,2,2],[2,6,1,3],[3,7,3,2],[0,8,1,3],[1,8,1,1],[1,9,6,2]],[[0,0,2,2],[2,0,1,5],[3,0,4,1],[3,1,3,2],[6,1,1,5],[0,2,1,5],[1,2,1,4],[3,3,2,2],[5,3,1,3],[2,5,2,1],[4,5,1,5],[1,6,3,1],[5,6,2,4],[0,7,4,1],[0,8,2,3],[2,8,2,2],[2,10,5,1]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,1,3],[5,0,2,2],[1,2,1,2],[2,2,1,5],[5,2,1,1],[6,2,1,5],[4,3,2,1],[0,4,2,3],[3,4,3,2],[3,6,2,5],[5,6,1,1],[0,7,3,4],[5,7,2,4]],[[0,0,1,5],[1,0,2,2],[3,0,1,5],[4,0,1,3],[5,0,2,2],[1,2,1,3],[2,2,1,6],[5,2,1,1],[6,2,1,6],[4,3,2,2],[0,5,2,3],[3,5,3,2],[3,7,2,4],[5,7,1,1],[0,8,3,3],[5,8,2,3]],[[0,0,1,5],[1,0,2,2],[3,0,1,5],[4,0,1,4],[5,0,2,2],[1,2,1,3],[2,2,1,5],[5,2,1,2],[6,2,1,5],[4,4,2,1],[0,5,2,2],[3,5,3,1],[3,6,2,5],[5,6,1,1],[0,7,3,4],[5,7,2,4]],[[0,0,1,4],[1,0,2,2],[3,0,1,4],[4,0,1,3],[5,0,2,2],[1,2,1,2],[2,2,1,4],[5,2,1,1],[6,2,1,4],[4,3,2,1],[0,4,2,2],[3,4,3,1],[3,5,2,6],[5,5,1,1],[0,6,3,5],[5,6,2,5]],[[0,0,5,1],[5,0,2,2],[0,1,2,2],[2,1,1,6],[3,1,1,5],[4,1,1,4],[5,2,1,3],[6,2,1,5],[0,3,1,6],[1,3,1,4],[4,5,2,1],[3,6,2,3],[5,6,1,1],[1,7,2,2],[5,7,2,2],[0,9,7,2]],[[0,0,1,5],[1,0,2,3],[3,0,1,5],[4,0,1,4],[5,0,2,3],[1,3,1,2],[2,3,1,4],[5,3,1,1],[6,3,1,4],[4,4,2,1],[0,5,2,2],[3,5,3,1],[3,6,2,5],[5,6,1,1],[0,7,3,4],[5,7,2,4]],[[0,0,5,1],[5,0,1,5],[6,0,1,6],[0,1,1,5],[1,1,2,2],[3,1,1,5],[4,1,1,4],[1,3,1,3],[2,3,1,4],[4,5,2,1],[0,6,2,3],[3,6,4,1],[2,7,3,2],[5,7,2,3],[0,9,5,1],[0,10,7,1]],[[0,0,2,2],[2,0,1,3],[3,0,1,5],[4,0,2,3],[6,0,1,4],[0,2,1,7],[1,2,1,1],[1,3,2,3],[4,3,1,2],[5,3,1,1],[5,4,2,3],[3,5,2,1],[1,6,3,3],[4,6,1,1],[4,7,3,4],[0,9,4,2]],[[0,0,1,5],[1,0,2,2],[3,0,2,3],[5,0,1,5],[6,0,1,8],[1,2,1,2],[2,2,1,1],[2,3,3,1],[1,4,4,1],[0,5,3,2],[3,5,3,1],[3,6,2,1],[5,6,1,2],[0,7,2,4],[2,7,3,1],[2,8,5,3]],[[0,0,4,1],[4,0,2,2],[6,0,1,5],[0,1,1,5],[1,1,3,2],[4,2,1,5],[5,2,1,3],[1,3,2,2],[3,3,1,5],[1,5,1,1],[2,5,1,6],[5,5,2,2],[0,6,2,5],[4,7,2,1],[6,7,1,4],[3,8,3,3]],[[0,0,4,1],[4,0,2,2],[6,0,1,4],[0,1,2,2],[2,1,2,3],[4,2,1,5],[5,2,1,2],[0,3,1,5],[1,3,1,3],[2,4,1,2],[3,4,1,5],[5,4,2,3],[1,6,2,2],[4,7,3,2],[0,8,3,2],[3,9,4,1],[0,10,7,1]],[[0,0,1,5],[1,0,5,1],[6,0,1,4],[1,1,1,4],[2,1,4,1],[2,2,1,5],[3,2,1,4],[4,2,1,3],[5,2,1,2],[5,4,2,1],[0,5,2,3],[4,5,3,1],[3,6,3,1],[6,6,1,5],[2,7,2,1],[4,7,2,4],[0,8,4,3]],[[0,0,3,2],[3,0,1,6],[4,0,2,2],[6,0,1,3],[0,2,1,4],[1,2,2,2],[4,2,1,4],[5,2,1,1],[5,3,2,2],[1,4,1,2],[2,4,1,6],[5,5,1,2],[6,5,1,5],[0,6,2,4],[3,6,2,1],[3,7,3,3],[0,10,7,1]],[[0,0,4,1],[4,0,1,5],[5,0,2,2],[0,1,2,3],[2,1,1,5],[3,1,1,4],[5,2,1,4],[6,2,1,5],[0,4,1,4],[1,4,1,3],[3,5,2,1],[2,6,4,1],[1,7,2,1],[3,7,2,2],[5,7,2,4],[0,8,3,1],[0,9,5,2]],[[0,0,5,1],[5,0,2,2],[0,1,1,4],[1,1,4,1],[1,2,5,1],[6,2,1,5],[1,3,2,2],[3,3,1,4],[4,3,2,2],[0,5,3,1],[4,5,1,5],[5,5,1,2],[0,6,1,5],[1,6,1,4],[2,6,1,1],[2,7,2,3],[5,7,2,3],[1,10,6,1]],[[0,0,4,1],[4,0,2,2],[6,0,1,6],[0,1,2,2],[2,1,1,3],[3,1,1,4],[4,2,1,5],[5,2,1,4],[0,3,1,4],[1,3,1,1],[1,4,2,1],[1,5,3,2],[5,6,2,4],[0,7,2,2],[2,7,3,3],[0,9,1,2],[1,9,1,1],[1,10,6,1]],[[0,0,1,4],[1,0,5,1],[6,0,1,5],[1,1,4,1],[5,1,1,4],[1,2,2,1],[3,2,1,5],[4,2,1,6],[1,3,1,1],[2,3,1,3],[0,4,2,2],[5,5,2,3],[0,6,1,5],[1,6,2,1],[1,7,1,4],[2,7,2,3],[4,8,3,2],[2,10,5,1]],[[0,0,1,5],[1,0,1,4],[2,0,2,2],[4,0,1,4],[5,0,2,2],[2,2,1,2],[3,2,1,5],[5,2,1,2],[6,2,1,4],[1,4,2,1],[4,4,2,1],[0,5,2,3],[2,5,1,2],[4,5,1,6],[5,5,1,1],[5,6,2,5],[2,7,2,1],[0,8,4,3]]],"10x10":[[[0,0,6,1],[6,0,2,2],[8,0,1,5],[9,0,1,6],[0,1,2,3],[2,1,1,4],[3,1,2,7],[5,1,1,6],[6,2,1,5],[7,2,1,3],[0,4,1,4],[1,4,1,1],[1,5,2,3],[7,5,2,1],[7,6,1,2],[8,6,2,4],[5,7,2,1],[0,8,8,2]],[[0,0,6,1],[6,0,2,2],[8,0,1,4],[9,0,1,5],[0,1,3,2],[3,1,1,3],[4,1,1,7],[5,1,1,5],[6,2,1,4],[7,2,1,2],[0,3,2,5],[2,3,1,1],[2,4,2,4],[7,4,2,1],[7,5,1,3],[8,5,2,5],[5,6,2,2],[0,8,8,2]],[[0,0,6,2],[6,0,2,3],[8,0,1,5],[9,0,1,6],[0,2,2,2],[2,2,1,3],[3,2,2,6],[5,2,1,5],[6,3,1,4],[7,3,1,2],[0,4,1,4],[1,4,1,1],[1,5,2,3],[7,5,2,1],[7,6,1,2],[8,6,2,4],[5,7,2,1],[0,8,8,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,5],[8,0,2,6],[0,1,2,3],[2,1,1,4],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,3],[0,4,1,4],[1,4,1,1],[1,5,2,3],[6,5,2,1],[6,6,1,2],[7,6,3,4],[4,7,2,1],[0,8,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[8,0,2,5],[0,1,2,2],[2,1,1,3],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,2],[0,3,1,5],[1,3,1,1],[1,4,2,4],[6,4,2,1],[6,5,1,3],[7,5,3,5],[4,7,2,1],[0,8,7,2]],[[0,0,6,1],[6,0,2,2],[8,0,1,4],[9,0,1,5],[0,1,3,2],[3,1,1,3],[4,1,1,6],[5,1,1,5],[6,2,1,4],[7,2,1,2],[0,3,2,4],[2,3,1,1],[2,4,2,3],[7,4,2,1],[7,5,1,2],[8,5,2,5],[5,6,2,1],[0,7,8,3]],[[0,0,6,1],[6,0,2,3],[8,0,1,5],[9,0,1,6],[0,1,3,3],[3,1,1,4],[4,1,1,7],[5,1,1,6],[6,3,1,4],[7,3,1,2],[0,4,2,4],[2,4,1,1],[2,5,2,3],[7,5,2,1],[7,6,1,2],[8,6,2,4],[5,7,2,1],[0,8,8,2]],[[0,0,6,1],[6,0,2,2],[8,0,1,5],[9,0,1,6],[0,1,3,3],[3,1,1,4],[4,1,1,7],[5,1,1,6],[6,2,1,5],[7,2,1,3],[0,4,1,4],[1,4,2,1],[1,5,3,3],[7,5,2,1],[7,6,1,2],[8,6,2,4],[5,7,2,1],[0,8,8,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[8,0,2,6],[0,1,2,2],[2,1,1,3],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,2],[0,3,1,5],[1,3,1,1],[1,4,2,4],[6,4,2,2],[6,6,1,2],[7,6,3,4],[4,7,2,1],[0,8,7,2]],[[0,0,5,1],[5,0,3,2],[8,0,1,4],[9,0,1,5],[0,1,2,2],[2,1,1,3],[3,1,1,6],[4,1,1,5],[5,2,1,4],[6,2,2,2],[0,3,1,4],[1,3,1,1],[1,4,2,3],[6,4,3,1],[6,5,2,2],[8,5,2,5],[4,6,2,1],[0,7,8,3]],[[0,0,5,1],[5,0,3,2],[8,0,1,4],[9,0,1,5],[0,1,2,2],[2,1,1,3],[3,1,1,7],[4,1,1,6],[5,2,2,5],[7,2,1,2],[0,3,1,5],[1,3,1,1],[1,4,2,4],[7,4,2,1],[7,5,1,3],[8,5,2,5],[4,7,3,1],[0,8,8,2]],[[0,0,3,2],[3,0,5,1],[8,0,1,6],[9,0,1,7],[3,1,1,6],[4,1,4,1],[0,2,2,2],[2,2,1,5],[4,2,1,6],[5,2,3,2],[0,4,1,6],[1,4,1,4],[5,4,2,3],[7,4,1,2],[7,6,2,1],[2,7,2,1],[5,7,5,3],[1,8,4,2]],[[0,0,1,5],[1,0,3,2],[4,0,2,3],[6,0,1,4],[7,0,3,2],[1,2,2,3],[3,2,1,7],[7,2,1,5],[8,2,1,6],[9,2,1,8],[4,3,1,5],[5,3,1,1],[5,4,2,3],[0,5,2,5],[2,5,1,4],[5,7,3,1],[4,8,5,1],[2,9,7,1]],[[0,0,2,3],[2,0,1,7],[3,0,1,5],[4,0,6,1],[4,1,3,2],[7,1,1,5],[8,1,2,3],[0,3,1,7],[1,3,1,6],[4,3,1,2],[5,3,2,3],[8,4,1,5],[9,4,1,6],[3,5,2,2],[5,6,3,2],[2,7,3,1],[2,8,6,1],[1,9,8,1]],[[0,0,1,6],[1,0,6,1],[7,0,1,5],[8,0,2,2],[1,1,1,5],[2,1,1,6],[3,1,3,2],[6,1,1,6],[8,2,1,3],[9,2,1,6],[3,3,1,6],[4,3,2,5],[7,5,2,2],[0,6,2,1],[0,7,3,2],[6,7,3,1],[4,8,6,1],[0,9,10,1]],[[0,0,3,2],[3,0,1,5],[4,0,4,1],[8,0,2,3],[4,1,2,2],[6,1,1,5],[7,1,1,4],[0,2,1,6],[1,2,2,3],[4,3,1,6],[5,3,1,4],[8,3,1,2],[9,3,1,6],[1,5,3,3],[7,5,2,1],[6,6,3,1],[5,7,4,2],[0,8,4,1],[0,9,10,1]],[[0,0,1,5],[1,0,6,1],[7,0,2,2],[9,0,1,5],[1,1,2,3],[3,1,1,5],[4,1,2,3],[6,1,1,4],[7,2,1,4],[8,2,1,3],[1,4,1,1],[2,4,1,6],[4,4,1,2],[5,4,1,1],[0,5,2,5],[5,5,2,5],[8,5,2,1],[3,6,2,4],[7,6,3,4]],[[0,0,1,4],[1,0,2,2],[3,0,7,1],[3,1,4,1],[7,1,1,4],[8,1,1,5],[9,1,1,6],[1,2,3,2],[4,2,1,5],[5,2,2,2],[0,4,4,1],[5,4,1,6],[6,4,1,1],[0,5,1,5],[1,5,3,2],[6,5,2,1],[6,6,3,1],[1,7,4,3],[6,7,4,3]],[[0,0,2,2],[2,0,1,3],[3,0,1,5],[4,0,5,1],[9,0,1,7],[4,1,1,4],[5,1,1,7],[6,1,2,3],[8,1,1,5],[0,2,1,6],[1,2,1,1],[1,3,2,3],[6,4,1,6],[7,4,1,2],[3,5,2,1],[1,6,4,2],[7,6,2,1],[7,7,3,3],[0,8,6,2]],[[0,0,4,1],[4,0,2,2],[6,0,4,1],[0,1,1,5],[1,1,3,2],[6,1,1,5],[7,1,2,3],[9,1,1,6],[4,2,1,6],[5,2,1,5],[1,3,2,3],[3,3,1,4],[7,4,1,2],[8,4,1,3],[0,6,2,2],[2,6,1,1],[6,6,2,1],[2,7,2,1],[5,7,5,3],[0,8,5,2]],[[0,0,1,5],[1,0,5,1],[6,0,1,5],[7,0,2,2],[9,0,1,5],[1,1,2,2],[3,1,1,5],[4,1,1,6],[5,1,1,4],[7,2,1,5],[8,2,1,3],[1,3,1,2],[2,3,1,3],[0,5,2,2],[5,5,2,4],[8,5,2,2],[2,6,2,1],[0,7,5,2],[7,7,3,2],[0,9,10,1]],[[0,0,2,3],[2,0,2,2],[4,0,5,1],[9,0,1,5],[4,1,1,5],[5,1,2,3],[7,1,1,5],[8,1,1,4],[2,2,1,6],[3,2,1,5],[0,3,1,6],[1,3,1,5],[5,4,1,2],[6,4,1,5],[8,5,2,1],[4,6,2,1],[7,6,3,3],[3,7,3,2],[1,8,2,1],[0,9,10,1]],[[0,0,4,1],[4,0,1,5],[5,0,5,1],[0,1,1,6],[1,1,1,5],[2,1,2,3],[5,1,1,5],[6,1,3,1],[9,1,1,6],[6,2,1,5],[7,2,1,6],[8,2,1,5],[2,4,1,2],[3,4,1,1],[3,5,2,1],[1,6,5,1],[0,7,7,1],[8,7,2,2],[0,8,8,1],[0,9,10,1]],[[0,0,1,5],[1,0,2,2],[3,0,5,1],[8,0,1,4],[9,0,1,5],[3,1,2,3],[5,1,1,6],[6,1,1,5],[7,1,1,3],[1,2,1,3],[2,2,1,4],[3,4,1,4],[4,4,1,5],[7,4,2,1],[0,5,2,1],[7,5,3,1],[0,6,3,2],[6,6,4,1],[5,7,5,2],[0,8,4,2],[4,9,6,1]],[[0,0,1,5],[1,0,2,2],[3,0,3,1],[6,0,1,7],[7,0,2,3],[9,0,1,5],[3,1,1,5],[4,1,1,6],[5,1,1,7],[1,2,1,3],[2,2,1,4],[7,3,1,3],[8,3,1,2],[0,5,2,2],[8,5,2,1],[2,6,2,1],[7,6,3,1],[0,7,3,3],[3,7,2,1],[6,7,4,1],[3,8,7,2]],[[0,0,4,1],[4,0,1,4],[5,0,1,5],[6,0,4,1],[0,1,1,5],[1,1,1,4],[2,1,2,2],[6,1,1,6],[7,1,1,4],[8,1,2,3],[2,3,1,2],[3,3,1,1],[3,4,2,1],[8,4,1,1],[9,4,1,4],[1,5,5,1],[7,5,2,3],[0,6,6,1],[0,7,3,3],[3,7,4,1],[3,8,7,2]],[[0,0,6,1],[6,0,2,2],[8,0,1,4],[9,0,1,5],[0,1,4,1],[4,1,1,6],[5,1,1,2],[0,2,1,5],[1,2,1,4],[2,2,2,2],[6,2,1,1],[7,2,1,2],[5,3,2,3],[2,4,1,2],[3,4,1,6],[7,4,2,1],[7,5,3,1],[1,6,2,1],[5,6,5,1],[0,7,3,3],[4,7,6,3]],[[0,0,4,1],[4,0,1,4],[5,0,4,1],[9,0,1,3],[0,1,1,5],[1,1,3,1],[5,1,2,3],[7,1,1,4],[8,1,1,2],[1,2,1,4],[2,2,2,3],[8,3,2,3],[4,4,2,4],[6,4,1,1],[2,5,1,4],[3,5,1,5],[6,5,2,3],[0,6,2,3],[8,6,1,2],[9,6,1,4],[4,8,5,2],[0,9,3,1]],[[0,0,2,2],[2,0,1,4],[3,0,5,1],[8,0,1,3],[9,0,1,5],[3,1,2,3],[5,1,3,2],[0,2,1,6],[1,2,1,5],[5,3,2,2],[7,3,2,1],[2,4,2,3],[4,4,1,6],[7,4,1,4],[8,4,1,1],[5,5,1,5],[6,5,1,4],[8,5,2,3],[1,7,3,1],[0,8,4,2],[7,8,3,1],[6,9,4,1]],[[0,0,2,2],[2,0,1,4],[3,0,1,5],[4,0,5,1],[9,0,1,4],[4,1,2,2],[6,1,1,7],[7,1,1,6],[8,1,1,3],[0,2,1,4],[1,2,1,2],[4,3,1,4],[5,3,1,5],[1,4,2,1],[8,4,2,3],[1,5,3,1],[0,6,2,2],[2,6,2,1],[2,7,3,1],[7,7,3,2],[0,8,7,1],[0,9,10,1]],[[0,0,2,2],[2,0,5,1],[7,0,3,2],[2,1,1,4],[3,1,2,2],[5,1,1,5],[6,1,1,4],[0,2,1,4],[1,2,1,3],[7,2,2,3],[9,2,1,4],[3,3,1,6],[4,3,1,4],[1,5,2,1],[6,5,3,1],[0,6,3,2],[5,6,5,1],[4,7,2,2],[6,7,4,3],[0,8,2,2],[2,8,1,1],[2,9,4,1]]],"9x10":[[[0,0,5,1],[5,0,2,2],[7,0,1,5],[8,0,1,6],[0,1,2,2],[2,1,1,4],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,3],[0,3,1,5],[1,3,1,2],[1,5,2,3],[6,5,2,1],[6,6,1,2],[7,6,2,4],[4,7,2,1],[0,8,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[8,0,1,5],[0,1,2,2],[2,1,1,3],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,2],[0,3,1,5],[1,3,1,1],[1,4,2,4],[6,4,2,1],[6,5,1,3],[7,5,2,5],[4,7,2,1],[0,8,7,2]],[[0,0,5,2],[5,0,2,3],[7,0,1,5],[8,0,1,6],[0,2,2,2],[2,2,1,3],[3,2,1,6],[4,2,1,5],[5,3,1,4],[6,3,1,2],[0,4,1,4],[1,4,1,1],[1,5,2,3],[6,5,2,1],[6,6,1,2],[7,6,2,4],[4,7,2,1],[0,8,7,2]],[[0,0,5,1],[5,0,2,3],[7,0,1,5],[8,0,1,6],[0,1,2,3],[2,1,1,4],[3,1,1,7],[4,1,1,6],[5,3,1,4],[6,3,1,2],[0,4,1,4],[1,4,1,1],[1,5,2,3],[6,5,2,1],[6,6,1,2],[7,6,2,4],[4,7,2,1],[0,8,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[8,0,1,6],[0,1,2,2],[2,1,1,3],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,2],[0,3,1,5],[1,3,1,1],[1,4,2,4],[6,4,2,2],[6,6,1,2],[7,6,2,4],[4,7,2,1],[0,8,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,5],[8,0,1,6],[0,1,2,3],[2,1,1,4],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,3],[0,4,1,4],[1,4,1,1],[1,5,2,3],[6,5,2,1],[6,6,1,2],[7,6,2,4],[4,7,2,1],[0,8,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[8,0,1,5],[0,1,2,2],[2,1,1,3],[3,1,1,7],[4,1,1,5],[5,2,1,4],[6,2,1,2],[0,3,1,5],[1,3,1,1],[1,4,2,4],[6,4,2,1],[6,5,1,3],[7,5,2,5],[4,6,2,2],[0,8,7,2]],[[0,0,4,1],[4,0,1,6],[5,0,2,2],[7,0,1,5],[8,0,1,6],[0,1,1,6],[1,1,3,2],[5,2,1,5],[6,2,1,3],[1,3,2,4],[3,3,1,3],[6,5,2,1],[3,6,2,3],[6,6,3,1],[0,7,3,2],[5,7,3,2],[8,7,1,3],[0,9,8,1]],[[0,0,1,5],[1,0,6,1],[7,0,2,3],[1,1,1,4],[2,1,4,1],[6,1,1,4],[2,2,1,5],[3,2,2,2],[5,2,1,5],[7,3,1,2],[8,3,1,5],[3,4,1,6],[4,4,1,4],[0,5,2,2],[6,5,2,2],[0,7,3,3],[5,7,3,1],[4,8,5,2]],[[0,0,1,5],[1,0,6,1],[7,0,2,3],[1,1,4,1],[5,1,1,3],[6,1,1,4],[1,2,2,2],[3,2,1,5],[4,2,1,2],[7,3,1,5],[8,3,1,7],[1,4,1,1],[2,4,1,6],[4,4,2,1],[0,5,2,5],[4,5,3,2],[3,7,4,1],[3,8,5,2]],[[0,0,5,1],[5,0,3,2],[8,0,1,4],[0,1,1,6],[1,1,1,5],[2,1,2,2],[4,1,1,5],[5,2,1,3],[6,2,2,1],[2,3,1,3],[3,3,1,7],[6,3,1,2],[7,3,1,1],[7,4,2,1],[5,5,4,1],[1,6,2,1],[4,6,5,4],[0,7,3,3]],[[0,0,1,5],[1,0,5,1],[6,0,2,2],[8,0,1,4],[1,1,2,2],[3,1,1,7],[4,1,2,2],[6,2,1,6],[7,2,1,2],[1,3,1,2],[2,3,1,5],[4,3,1,5],[5,3,1,7],[7,4,2,3],[0,5,2,3],[7,7,1,1],[8,7,1,3],[0,8,5,2],[6,8,2,2]],[[0,0,5,1],[5,0,1,5],[6,0,2,2],[8,0,1,5],[0,1,1,5],[1,1,1,4],[2,1,3,2],[6,2,1,5],[7,2,1,3],[2,3,2,1],[4,3,1,2],[2,4,1,1],[3,4,1,5],[1,5,2,1],[4,5,2,5],[7,5,2,2],[0,6,3,3],[6,7,3,3],[0,9,4,1]],[[0,0,2,2],[2,0,1,6],[3,0,1,5],[4,0,5,1],[4,1,1,4],[5,1,1,5],[6,1,1,4],[7,1,2,2],[0,2,1,5],[1,2,1,4],[7,3,1,2],[8,3,1,5],[3,5,2,3],[6,5,2,1],[1,6,2,1],[5,6,3,2],[0,7,2,3],[2,7,1,1],[2,8,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,5],[8,0,1,6],[0,1,4,1],[4,1,1,4],[0,2,1,5],[1,2,1,4],[2,2,2,2],[5,2,1,7],[6,2,1,3],[2,4,1,2],[3,4,1,1],[3,5,2,2],[6,5,2,1],[1,6,2,1],[6,6,3,3],[0,7,5,2],[0,9,9,1]],[[0,0,2,2],[2,0,5,1],[7,0,1,4],[8,0,1,5],[2,1,1,4],[3,1,4,1],[0,2,1,5],[1,2,1,4],[3,2,2,2],[5,2,1,4],[6,2,1,2],[3,4,1,1],[4,4,1,4],[6,4,2,1],[2,5,2,1],[6,5,3,1],[1,6,3,1],[5,6,4,2],[0,7,4,3],[4,8,5,2]],[[0,0,2,3],[2,0,1,5],[3,0,3,1],[6,0,1,6],[7,0,2,2],[3,1,1,6],[4,1,2,2],[7,2,1,4],[8,2,1,6],[0,3,1,5],[1,3,1,2],[4,3,1,4],[5,3,1,6],[1,5,2,2],[6,6,2,2],[1,7,4,1],[0,8,2,2],[2,8,3,1],[6,8,3,2],[2,9,4,1]],[[0,0,2,2],[2,0,1,4],[3,0,5,1],[8,0,1,4],[3,1,1,4],[4,1,1,6],[5,1,1,5],[6,1,2,3],[0,2,1,4],[1,2,1,2],[1,4,2,1],[6,4,3,1],[1,5,3,1],[6,5,1,1],[7,5,2,4],[0,6,2,3],[2,6,2,1],[5,6,2,3],[2,7,3,2],[0,9,9,1]],[[0,0,1,5],[1,0,2,3],[3,0,1,4],[4,0,4,1],[8,0,1,4],[4,1,1,6],[5,1,3,1],[5,2,1,6],[6,2,1,3],[7,2,1,2],[1,3,1,2],[2,3,1,1],[2,4,2,3],[7,4,2,1],[0,5,2,3],[6,5,3,2],[2,7,3,1],[6,7,2,1],[8,7,1,3],[0,8,8,2]],[[0,0,1,6],[1,0,1,4],[2,0,2,2],[4,0,2,3],[6,0,1,4],[7,0,1,5],[8,0,1,6],[2,2,1,2],[3,2,1,4],[4,3,1,5],[5,3,1,1],[1,4,2,2],[5,4,2,1],[5,5,1,5],[6,5,2,1],[0,6,4,1],[6,6,3,4],[0,7,2,2],[2,7,2,1],[2,8,3,1],[0,9,5,1]],[[0,0,4,1],[4,0,1,6],[5,0,4,1],[0,1,1,5],[1,1,3,2],[5,1,1,3],[6,1,3,1],[6,2,2,2],[8,2,1,4],[1,3,2,2],[3,3,1,4],[5,4,3,1],[1,5,1,1],[2,5,1,5],[5,5,1,1],[6,5,1,5],[7,5,1,1],[0,6,2,4],[4,6,2,1],[7,6,2,4],[3,7,3,3]],[[0,0,5,1],[5,0,1,5],[6,0,3,2],[0,1,1,5],[1,1,4,1],[1,2,3,1],[4,2,1,4],[6,2,2,2],[8,2,1,4],[1,3,1,2],[2,3,2,1],[2,4,1,1],[3,4,1,4],[6,4,1,1],[7,4,1,2],[1,5,2,1],[5,5,2,1],[0,6,3,3],[4,6,5,2],[3,8,6,1],[0,9,9,1]],[[0,0,1,5],[1,0,4,1],[5,0,1,4],[6,0,2,2],[8,0,1,6],[1,1,2,2],[3,1,1,3],[4,1,1,4],[6,2,1,2],[7,2,1,4],[1,3,1,2],[2,3,1,1],[2,4,2,3],[5,4,2,1],[0,5,2,3],[4,5,3,2],[7,6,2,3],[2,7,5,1],[0,8,1,2],[1,8,6,1],[1,9,8,1]],[[0,0,5,1],[5,0,1,4],[6,0,2,2],[8,0,1,5],[0,1,1,4],[1,1,2,2],[3,1,1,5],[4,1,1,3],[6,2,1,5],[7,2,1,3],[1,3,1,2],[2,3,1,4],[4,4,2,2],[0,5,2,2],[7,5,2,2],[3,6,2,2],[5,6,1,3],[0,7,1,3],[1,7,2,1],[6,7,3,2],[1,8,4,2],[5,9,4,1]],[[0,0,4,1],[4,0,2,2],[6,0,1,5],[7,0,2,2],[0,1,3,1],[3,1,1,5],[0,2,2,2],[2,2,1,5],[4,2,1,4],[5,2,1,6],[7,2,1,3],[8,2,1,5],[0,4,1,5],[1,4,1,3],[6,5,2,2],[3,6,2,2],[1,7,2,2],[6,7,1,1],[7,7,2,3],[3,8,1,1],[4,8,3,2],[0,9,4,1]],[[0,0,1,4],[1,0,5,1],[6,0,1,4],[7,0,1,5],[8,0,1,6],[1,1,4,1],[5,1,1,3],[1,2,3,1],[4,2,1,4],[1,3,2,1],[3,3,1,4],[0,4,2,2],[2,4,1,4],[5,4,2,1],[5,5,3,1],[0,6,1,4],[1,6,1,2],[4,6,5,1],[3,7,5,1],[8,7,1,2],[1,8,7,1],[1,9,8,1]],[[0,0,2,2],[2,0,4,1],[6,0,2,2],[8,0,1,4],[2,1,1,4],[3,1,2,2],[5,1,1,5],[0,2,1,5],[1,2,1,4],[6,2,1,3],[7,2,1,2],[3,3,1,2],[4,3,1,5],[7,4,2,1],[2,5,2,1],[6,5,2,1],[8,5,1,4],[1,6,3,1],[5,6,3,2],[0,7,4,2],[4,8,4,1],[0,9,9,1]]],"9x11":[[[0,0,5,1],[5,0,2,2],[7,0,1,5],[8,0,1,6],[0,1,2,3],[2,1,1,4],[3,1,1,8],[4,1,1,7],[5,2,1,6],[6,2,1,3],[0,4,1,5],[1,4,1,1],[1,5,2,4],[6,5,2,1],[6,6,1,3],[7,6,2,5],[4,8,2,1],[0,9,7,2]],[[0,0,5,2],[5,0,2,3],[7,0,1,6],[8,0,1,7],[0,2,2,2],[2,2,1,4],[3,2,1,7],[4,2,1,6],[5,3,1,5],[6,3,1,3],[0,4,1,5],[1,4,1,2],[1,6,2,3],[6,6,2,1],[6,7,1,2],[7,7,2,4],[4,8,2,1],[0,9,7,2]],[[0,0,5,1],[5,0,3,2],[8,0,1,4],[0,1,3,2],[3,1,1,4],[4,1,1,5],[5,2,2,4],[7,2,1,2],[0,3,1,6],[1,3,2,2],[7,4,2,2],[1,5,3,3],[4,6,4,1],[8,6,1,5],[4,7,3,1],[7,7,1,2],[1,8,6,1],[0,9,8,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,5],[8,0,1,7],[0,1,2,3],[2,1,1,4],[3,1,1,8],[4,1,1,7],[5,2,1,6],[6,2,1,3],[0,4,1,5],[1,4,1,1],[1,5,2,4],[6,5,2,2],[6,7,1,2],[7,7,2,4],[4,8,2,1],[0,9,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[8,0,1,6],[0,1,2,2],[2,1,1,3],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,2],[0,3,1,5],[1,3,1,1],[1,4,2,4],[6,4,2,2],[6,6,1,2],[7,6,2,5],[4,7,2,1],[0,8,7,3]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[8,0,1,5],[0,1,2,2],[2,1,1,3],[3,1,1,7],[4,1,1,6],[5,2,1,5],[6,2,1,2],[0,3,1,5],[1,3,1,1],[1,4,2,4],[6,4,2,1],[6,5,1,3],[7,5,2,6],[4,7,2,1],[0,8,7,3]],[[0,0,4,2],[4,0,2,3],[6,0,1,4],[7,0,2,2],[0,2,2,4],[2,2,2,3],[7,2,1,5],[8,2,1,7],[4,3,1,2],[5,3,1,1],[5,4,2,3],[2,5,3,1],[0,6,4,2],[4,6,1,3],[5,7,3,2],[0,8,2,3],[2,8,2,1],[2,9,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,2,4],[0,1,2,2],[2,1,2,4],[4,1,1,5],[5,2,1,4],[6,2,1,2],[0,3,1,6],[1,3,1,2],[6,4,3,2],[1,5,3,3],[4,6,3,1],[7,6,2,5],[4,7,2,1],[6,7,1,2],[1,8,5,1],[0,9,7,2]],[[0,0,5,1],[5,0,2,4],[7,0,1,6],[8,0,1,7],[0,1,2,4],[2,1,1,5],[3,1,1,8],[4,1,1,7],[5,4,1,4],[6,4,1,2],[0,5,1,4],[1,5,1,1],[1,6,2,3],[6,6,2,1],[6,7,1,2],[7,7,2,4],[4,8,2,1],[0,9,7,2]],[[0,0,5,2],[5,0,2,4],[7,0,1,6],[8,0,1,7],[0,2,2,3],[2,2,1,4],[3,2,1,7],[4,2,1,6],[5,4,1,4],[6,4,1,2],[0,5,1,4],[1,5,1,1],[1,6,2,3],[6,6,2,1],[6,7,1,2],[7,7,2,4],[4,8,2,1],[0,9,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,2,4],[0,1,3,2],[3,1,1,4],[4,1,1,5],[5,2,1,4],[6,2,1,2],[0,3,1,6],[1,3,2,2],[6,4,3,2],[1,5,3,3],[4,6,3,1],[7,6,2,5],[4,7,2,1],[6,7,1,2],[1,8,5,1],[0,9,7,2]],[[0,0,5,1],[5,0,2,3],[7,0,1,5],[8,0,1,6],[0,1,2,3],[2,1,1,4],[3,1,1,7],[4,1,1,6],[5,3,1,4],[6,3,1,2],[0,4,1,4],[1,4,1,1],[1,5,2,3],[6,5,2,1],[6,6,1,2],[7,6,2,5],[4,7,2,1],[0,8,7,3]],[[0,0,2,2],[2,0,1,6],[3,0,6,1],[3,1,5,1],[8,1,1,6],[0,2,1,6],[1,2,1,4],[3,2,1,6],[4,2,1,7],[5,2,1,6],[6,2,2,3],[6,5,1,3],[7,5,1,2],[1,6,2,2],[7,7,2,4],[0,8,4,3],[5,8,2,1],[4,9,3,2]],[[0,0,1,6],[1,0,2,4],[3,0,2,3],[5,0,1,5],[6,0,3,2],[6,2,1,5],[7,2,2,3],[3,3,1,4],[4,3,1,2],[1,4,1,2],[2,4,1,6],[4,5,2,2],[7,5,1,4],[8,5,1,6],[0,6,2,4],[3,7,4,2],[3,9,5,1],[0,10,8,1]],[[0,0,1,6],[1,0,3,2],[4,0,1,5],[5,0,2,3],[7,0,1,4],[8,0,1,6],[1,2,2,3],[3,2,1,5],[5,3,1,2],[6,3,1,1],[6,4,2,2],[1,5,1,1],[2,5,1,6],[4,5,2,2],[0,6,2,5],[6,6,3,3],[3,7,3,2],[3,9,6,2]],[[0,0,1,6],[1,0,6,1],[7,0,2,3],[1,1,5,1],[6,1,1,5],[1,2,2,3],[3,2,1,6],[4,2,2,3],[7,3,1,6],[8,3,1,8],[1,5,1,1],[2,5,1,4],[4,5,1,3],[5,5,1,1],[0,6,2,3],[5,6,2,3],[3,8,2,1],[0,9,8,2]],[[0,0,3,2],[3,0,2,3],[5,0,1,5],[6,0,2,3],[8,0,1,5],[0,2,2,4],[2,2,1,5],[3,3,1,5],[4,3,1,2],[6,3,1,5],[7,3,1,2],[4,5,2,3],[7,5,2,3],[0,6,1,5],[1,6,1,1],[1,7,2,3],[3,8,3,2],[6,8,3,3],[1,10,5,1]],[[0,0,6,1],[6,0,1,5],[7,0,1,6],[8,0,1,7],[0,1,2,2],[2,1,1,5],[3,1,2,3],[5,1,1,4],[0,3,1,4],[1,3,1,3],[3,4,1,5],[4,4,1,6],[5,5,2,1],[1,6,2,1],[5,6,3,1],[0,7,3,2],[5,7,4,3],[0,9,4,2],[4,10,5,1]],[[0,0,5,1],[5,0,1,6],[6,0,1,5],[7,0,2,2],[0,1,1,5],[1,1,2,3],[3,1,1,6],[4,1,1,5],[7,2,1,3],[8,2,1,6],[1,4,1,2],[2,4,1,5],[6,5,2,2],[0,6,2,3],[4,6,2,1],[3,7,4,2],[7,7,1,1],[7,8,2,3],[0,9,7,2]],[[0,0,2,3],[2,0,5,1],[7,0,2,3],[2,1,2,2],[4,1,1,6],[5,1,1,5],[6,1,1,4],[0,3,1,6],[1,3,2,3],[3,3,1,6],[7,3,1,2],[8,3,1,4],[6,5,2,1],[1,6,1,3],[2,6,1,5],[5,6,3,1],[4,7,5,2],[0,9,2,2],[3,9,6,2]],[[0,0,2,3],[2,0,2,2],[4,0,1,6],[5,0,2,3],[7,0,1,4],[8,0,1,5],[2,2,1,5],[3,2,1,4],[0,3,1,6],[1,3,1,5],[5,3,1,5],[6,3,1,1],[6,4,2,1],[6,5,1,5],[7,5,2,6],[3,6,2,1],[2,7,3,1],[1,8,5,1],[0,9,6,1],[0,10,7,1]],[[0,0,1,6],[1,0,5,1],[6,0,1,4],[7,0,2,2],[1,1,4,1],[5,1,1,5],[1,2,2,3],[3,2,1,6],[4,2,1,5],[7,2,1,2],[8,2,1,5],[6,4,2,2],[1,5,1,1],[2,5,1,6],[0,6,2,5],[5,6,3,1],[4,7,3,1],[7,7,2,3],[3,8,4,2],[3,10,6,1]],[[0,0,5,1],[5,0,1,5],[6,0,3,2],[0,1,3,1],[3,1,1,6],[4,1,1,5],[0,2,1,7],[1,2,2,2],[6,2,2,2],[8,2,1,5],[1,4,1,5],[2,4,1,4],[6,4,1,1],[7,4,1,3],[5,5,2,1],[4,6,3,1],[3,7,6,1],[2,8,5,1],[7,8,2,3],[0,9,7,2]],[[0,0,5,1],[5,0,2,3],[7,0,2,2],[0,1,1,5],[1,1,4,1],[1,2,1,4],[2,2,2,2],[4,2,1,5],[7,2,1,5],[8,2,1,8],[5,3,1,5],[6,3,1,4],[2,4,1,4],[3,4,1,3],[0,6,2,3],[3,7,2,1],[6,7,2,3],[2,8,4,1],[0,9,6,1],[0,10,9,1]],[[0,0,5,1],[5,0,2,2],[7,0,1,3],[8,0,1,6],[0,1,2,3],[2,1,2,2],[4,1,1,5],[5,2,1,4],[6,2,1,1],[2,3,1,6],[3,3,1,5],[6,3,2,2],[0,4,1,6],[1,4,1,5],[6,5,1,5],[7,5,1,1],[4,6,2,2],[7,6,2,4],[3,8,3,2],[1,9,2,1],[0,10,9,1]],[[0,0,5,1],[5,0,1,5],[6,0,3,2],[0,1,1,4],[1,1,2,2],[3,1,1,6],[4,1,1,5],[6,2,2,3],[8,2,1,7],[1,3,1,2],[2,3,1,4],[0,5,2,3],[5,5,3,1],[4,6,2,2],[6,6,1,4],[7,6,1,3],[2,7,2,1],[0,8,3,3],[3,8,3,2],[7,9,2,2],[3,10,4,1]],[[0,0,2,2],[2,0,1,5],[3,0,4,1],[7,0,2,2],[3,1,1,4],[4,1,1,7],[5,1,2,3],[0,2,1,6],[1,2,1,5],[7,2,1,4],[8,2,1,5],[5,4,1,5],[6,4,1,2],[2,5,2,2],[6,6,2,1],[1,7,3,1],[6,7,3,2],[0,8,2,2],[2,8,3,1],[2,9,7,1],[0,10,9,1]],[[0,0,5,1],[5,0,1,5],[6,0,3,2],[0,1,1,5],[1,1,3,1],[4,1,1,7],[1,2,2,2],[3,2,1,5],[6,2,2,2],[8,2,1,4],[1,4,1,2],[2,4,1,3],[6,4,1,1],[7,4,1,2],[5,5,2,3],[0,6,2,3],[7,6,2,2],[2,7,2,2],[4,8,5,2],[0,9,4,1],[0,10,9,1]],[[0,0,2,2],[2,0,6,1],[8,0,1,5],[2,1,1,4],[3,1,2,2],[5,1,1,4],[6,1,1,5],[7,1,1,4],[0,2,1,5],[1,2,1,3],[3,3,1,6],[4,3,1,2],[1,5,2,2],[4,5,2,3],[7,5,2,1],[6,6,3,2],[0,7,2,3],[2,7,1,2],[4,8,5,1],[2,9,5,1],[7,9,2,2],[0,10,7,1]],[[0,0,1,3],[1,0,2,2],[3,0,4,1],[7,0,2,3],[3,1,2,2],[5,1,1,6],[6,1,1,4],[1,2,1,1],[2,2,1,4],[0,3,2,2],[3,3,1,5],[4,3,1,6],[7,3,1,2],[8,3,1,5],[0,5,1,3],[1,5,1,1],[6,5,2,2],[1,6,2,2],[5,7,3,1],[0,8,4,1],[5,8,4,3],[0,9,5,2]],[[0,0,1,5],[1,0,5,1],[6,0,1,5],[7,0,2,2],[1,1,1,4],[2,1,1,5],[3,1,2,2],[5,1,1,5],[7,2,1,3],[8,2,1,4],[3,3,1,5],[4,3,1,6],[0,5,2,1],[6,5,2,1],[0,6,1,5],[1,6,2,2],[5,6,4,1],[5,7,3,2],[8,7,1,4],[1,8,3,2],[4,9,4,1],[1,10,7,1]],[[0,0,1,5],[1,0,4,1],[5,0,1,5],[6,0,1,4],[7,0,2,2],[1,1,1,4],[2,1,1,5],[3,1,1,6],[4,1,1,5],[7,2,1,2],[8,2,1,3],[6,4,2,1],[0,5,2,1],[5,5,4,1],[0,6,3,2],[4,6,3,1],[7,6,1,3],[8,6,1,4],[3,7,4,1],[0,8,7,1],[0,9,8,1],[0,10,9,1]]],"8x12":[[[0,0,5,1],[5,0,2,2],[7,0,1,5],[0,1,2,3],[2,1,2,5],[4,1,1,6],[5,2,1,5],[6,2,1,3],[0,4,1,6],[1,4,1,2],[6,5,2,2],[1,6,3,3],[4,7,3,1],[7,7,1,5],[4,8,2,1],[6,8,1,2],[1,9,5,1],[0,10,7,2]],[[0,0,5,1],[5,0,2,3],[7,0,1,5],[0,1,2,3],[2,1,1,5],[3,1,2,6],[5,3,1,4],[6,3,1,2],[0,4,1,6],[1,4,1,2],[6,5,2,2],[1,6,2,3],[3,7,4,1],[7,7,1,5],[3,8,3,1],[6,8,1,2],[1,9,5,1],[0,10,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[0,1,3,2],[3,1,1,4],[4,1,1,5],[5,2,1,4],[6,2,1,2],[0,3,1,7],[1,3,2,2],[6,4,2,2],[1,5,3,4],[4,6,3,2],[7,6,1,6],[4,8,2,1],[6,8,1,2],[1,9,5,1],[0,10,7,2]],[[0,0,2,2],[2,0,2,3],[4,0,1,4],[5,0,3,2],[0,2,1,4],[1,2,1,3],[5,2,2,5],[7,2,1,7],[2,3,1,2],[3,3,1,1],[3,4,2,3],[1,5,2,1],[0,6,2,2],[2,6,1,3],[3,7,4,2],[0,8,1,4],[1,8,1,1],[1,9,7,3]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[0,1,2,2],[2,1,1,4],[3,1,2,5],[5,2,1,4],[6,2,1,2],[0,3,1,6],[1,3,1,2],[6,4,2,2],[1,5,2,3],[3,6,4,1],[7,6,1,6],[3,7,3,1],[6,7,1,2],[1,8,5,1],[0,9,7,3]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[0,1,3,2],[3,1,1,4],[4,1,1,5],[5,2,1,4],[6,2,1,2],[0,3,2,7],[2,3,1,2],[6,4,2,2],[2,5,2,4],[4,6,3,2],[7,6,1,6],[4,8,2,1],[6,8,1,2],[2,9,4,1],[0,10,7,2]],[[0,0,4,1],[4,0,2,2],[6,0,2,4],[0,1,2,2],[2,1,1,4],[3,1,1,5],[4,2,1,4],[5,2,1,2],[0,3,1,6],[1,3,1,2],[5,4,3,2],[1,5,2,3],[3,6,3,1],[6,6,2,6],[3,7,2,1],[5,7,1,2],[1,8,4,1],[0,9,6,3]],[[0,0,5,1],[5,0,2,2],[7,0,1,5],[0,1,2,2],[2,1,2,5],[4,1,1,6],[5,2,1,5],[6,2,1,3],[0,3,1,7],[1,3,1,3],[6,5,2,2],[1,6,3,3],[4,7,3,1],[7,7,1,5],[4,8,2,1],[6,8,1,2],[1,9,5,1],[0,10,7,2]],[[0,0,4,2],[4,0,3,3],[7,0,1,5],[0,2,2,2],[2,2,1,4],[3,2,1,5],[4,3,1,4],[5,3,2,2],[0,4,1,6],[1,4,1,2],[5,5,3,2],[1,6,2,3],[3,7,4,1],[7,7,1,5],[3,8,2,1],[5,8,2,2],[1,9,4,1],[0,10,7,2]],[[0,0,5,1],[5,0,2,2],[7,0,1,5],[0,1,3,3],[3,1,1,5],[4,1,1,6],[5,2,1,5],[6,2,1,3],[0,4,2,6],[2,4,1,2],[6,5,2,2],[2,6,2,3],[4,7,3,1],[7,7,1,5],[4,8,2,1],[6,8,1,2],[2,9,4,1],[0,10,7,2]],[[0,0,4,1],[4,0,2,3],[6,0,2,5],[0,1,2,3],[2,1,1,5],[3,1,1,6],[4,3,1,4],[5,3,1,2],[0,4,1,6],[1,4,1,2],[5,5,3,2],[1,6,2,3],[3,7,3,1],[6,7,2,5],[3,8,2,1],[5,8,1,2],[1,9,4,1],[0,10,6,2]],[[0,0,2,2],[2,0,2,3],[4,0,2,4],[6,0,2,2],[0,2,1,4],[1,2,1,3],[6,2,1,5],[7,2,1,8],[2,3,1,2],[3,3,1,1],[3,4,3,3],[1,5,2,1],[0,6,2,3],[2,6,1,4],[3,7,4,3],[0,9,1,3],[1,9,1,1],[1,10,7,2]],[[0,0,1,6],[1,0,3,2],[4,0,1,5],[5,0,3,2],[1,2,1,4],[2,2,1,6],[3,2,1,5],[5,2,2,3],[7,2,1,6],[4,5,2,2],[6,5,1,3],[0,6,2,2],[3,7,3,2],[0,8,3,2],[6,8,2,4],[3,9,2,1],[5,9,1,3],[0,10,5,2]],[[0,0,1,6],[1,0,1,5],[2,0,2,3],[4,0,1,6],[5,0,3,2],[5,2,2,3],[7,2,1,4],[2,3,1,2],[3,3,1,3],[1,5,2,1],[5,5,1,4],[6,5,1,1],[0,6,3,2],[3,6,2,3],[6,6,2,6],[0,8,2,4],[2,8,1,1],[2,9,4,3]],[[0,0,5,1],[5,0,2,3],[7,0,1,6],[0,1,1,5],[1,1,2,3],[3,1,1,6],[4,1,1,8],[5,3,1,4],[6,3,1,3],[1,4,1,2],[2,4,1,3],[0,6,2,2],[6,6,2,1],[2,7,2,2],[5,7,3,2],[0,8,1,4],[1,8,1,1],[1,9,7,3]],[[0,0,2,3],[2,0,1,5],[3,0,5,1],[3,1,3,2],[6,1,2,3],[0,3,1,7],[1,3,1,6],[3,3,2,2],[5,3,1,5],[6,4,1,5],[7,4,1,6],[2,5,2,2],[4,5,1,3],[2,7,1,2],[3,7,1,1],[3,8,3,1],[1,9,6,1],[0,10,8,2]],[[0,0,4,1],[4,0,2,2],[6,0,1,5],[7,0,1,7],[0,1,1,5],[1,1,2,2],[3,1,1,6],[4,2,1,5],[5,2,1,3],[1,3,1,3],[2,3,1,6],[5,5,2,2],[0,6,2,2],[3,7,3,2],[6,7,2,3],[0,8,1,4],[1,8,1,1],[1,9,5,1],[1,10,7,2]],[[0,0,2,3],[2,0,1,7],[3,0,1,5],[4,0,2,3],[6,0,1,4],[7,0,1,7],[0,3,1,6],[1,3,1,4],[4,3,1,2],[5,3,1,1],[5,4,2,3],[3,5,2,3],[1,7,2,1],[5,7,1,3],[6,7,2,5],[1,8,4,1],[0,9,2,3],[2,9,3,1],[2,10,4,2]],[[0,0,1,5],[1,0,5,1],[6,0,1,5],[7,0,1,6],[1,1,3,2],[4,1,1,5],[5,1,1,4],[1,3,2,2],[3,3,1,5],[0,5,2,3],[2,5,1,5],[5,5,2,1],[4,6,4,1],[4,7,3,1],[7,7,1,3],[0,8,1,4],[1,8,1,2],[3,8,4,2],[1,10,7,2]],[[0,0,2,2],[2,0,1,5],[3,0,5,1],[3,1,1,6],[4,1,3,2],[7,1,1,5],[0,2,1,6],[1,2,1,3],[4,3,1,5],[5,3,1,4],[6,3,1,3],[1,5,2,2],[6,6,2,1],[1,7,3,1],[5,7,3,2],[0,8,3,3],[3,8,2,1],[3,9,5,2],[0,11,8,1]],[[0,0,2,3],[2,0,5,1],[7,0,1,5],[2,1,1,5],[3,1,2,2],[5,1,2,3],[0,3,1,5],[1,3,1,4],[3,3,1,2],[4,3,1,1],[4,4,3,1],[3,5,5,1],[2,6,5,1],[7,6,1,4],[1,7,6,1],[0,8,2,3],[2,8,5,2],[2,10,4,1],[6,10,2,2],[0,11,6,1]],[[0,0,4,1],[4,0,1,5],[5,0,2,3],[7,0,1,6],[0,1,1,5],[1,1,3,1],[1,2,2,3],[3,2,1,4],[5,3,1,2],[6,3,1,3],[1,5,1,1],[2,5,1,4],[4,5,2,1],[0,6,2,3],[3,6,2,3],[5,6,1,5],[6,6,2,6],[0,9,1,3],[1,9,4,2],[1,11,5,1]],[[0,0,5,1],[5,0,2,2],[7,0,1,6],[0,1,1,5],[1,1,4,1],[1,2,2,2],[3,2,4,1],[3,3,1,5],[4,3,1,7],[5,3,1,5],[6,3,1,3],[1,4,1,2],[2,4,1,4],[0,6,2,2],[6,6,2,1],[6,7,1,1],[7,7,1,5],[0,8,4,2],[5,8,2,4],[0,10,5,2]],[[0,0,1,4],[1,0,2,3],[3,0,5,1],[3,1,4,1],[7,1,1,5],[3,2,2,3],[5,2,1,6],[6,2,1,4],[1,3,1,1],[2,3,1,5],[0,4,2,2],[3,5,1,6],[4,5,1,3],[0,6,1,6],[1,6,1,2],[6,6,2,3],[1,8,2,3],[4,8,2,1],[4,9,4,2],[1,11,7,1]],[[0,0,5,1],[5,0,1,4],[6,0,2,2],[0,1,1,5],[1,1,2,2],[3,1,2,3],[6,2,1,3],[7,2,1,4],[1,3,1,3],[2,3,1,6],[3,4,1,5],[4,4,2,1],[4,5,1,5],[5,5,2,1],[0,6,2,3],[5,6,1,4],[6,6,2,3],[0,9,4,1],[6,9,1,1],[7,9,1,3],[0,10,7,2]],[[0,0,1,5],[1,0,1,4],[2,0,2,3],[4,0,3,1],[7,0,1,6],[4,1,2,2],[6,1,1,5],[2,3,3,1],[5,3,1,7],[1,4,3,1],[4,4,1,5],[0,5,2,2],[2,5,1,5],[3,5,1,4],[6,6,2,3],[0,7,1,5],[1,7,1,3],[3,9,2,1],[6,9,1,1],[7,9,1,3],[1,10,6,2]],[[0,0,4,1],[4,0,1,6],[5,0,1,3],[6,0,2,1],[0,1,1,4],[1,1,2,2],[3,1,1,7],[6,1,1,2],[7,1,1,4],[1,3,1,2],[2,3,1,5],[5,3,2,2],[0,5,2,2],[5,5,3,1],[4,6,3,2],[7,6,1,6],[0,7,1,5],[1,7,1,3],[2,8,4,2],[6,8,1,4],[1,10,5,2]],[[0,0,1,5],[1,0,2,2],[3,0,5,1],[3,1,1,5],[4,1,2,2],[6,1,1,3],[7,1,1,4],[1,2,1,3],[2,2,1,4],[4,3,1,5],[5,3,1,1],[5,4,2,1],[0,5,2,3],[5,5,1,6],[6,5,2,2],[2,6,2,2],[6,7,1,4],[7,7,1,5],[0,8,1,4],[1,8,4,3],[1,11,6,1]],[[0,0,4,1],[4,0,1,6],[5,0,3,1],[0,1,1,5],[1,1,1,4],[2,1,2,2],[5,1,2,3],[7,1,1,4],[2,3,1,2],[3,3,1,4],[5,4,1,2],[6,4,1,1],[1,5,2,1],[6,5,2,3],[0,6,3,2],[4,6,2,1],[3,7,2,2],[5,7,1,1],[0,8,2,4],[2,8,1,1],[5,8,3,4],[2,9,3,3]],[[0,0,5,1],[5,0,2,2],[7,0,1,4],[0,1,1,4],[1,1,2,2],[3,1,1,5],[4,1,1,4],[5,2,1,3],[6,2,1,2],[1,3,1,2],[2,3,1,5],[6,4,2,3],[0,5,2,2],[4,5,2,1],[3,6,2,3],[5,6,1,1],[0,7,1,5],[1,7,1,1],[5,7,3,4],[1,8,2,1],[1,9,4,2],[1,11,7,1]],[[0,0,4,1],[4,0,1,4],[5,0,2,2],[7,0,1,6],[0,1,1,3],[1,1,2,2],[3,1,1,3],[5,2,1,5],[6,2,1,4],[1,3,1,1],[2,3,1,5],[0,4,2,3],[3,4,2,2],[3,6,1,5],[4,6,1,6],[6,6,2,1],[0,7,1,3],[1,7,1,1],[5,7,3,5],[1,8,2,2],[0,10,3,1],[0,11,4,1]],[[0,0,2,2],[2,0,1,4],[3,0,4,1],[7,0,1,4],[3,1,2,2],[5,1,2,3],[0,2,1,4],[1,2,1,3],[3,3,1,1],[4,3,1,6],[2,4,2,1],[5,4,1,5],[6,4,2,2],[1,5,3,1],[0,6,2,3],[2,6,2,2],[6,6,1,3],[7,6,1,6],[2,8,1,1],[3,8,1,4],[0,9,3,3],[4,9,3,3]]]};
function tenBand(s){return s===0?2:fourBand(s);}
function tenDims(s,key){const b=tenBand(s);return key==='mine_field'?[[5,5],[6,7],[8,8],[8,9],[9,9],[9,10],[10,10]][b]:[[[4,4]],[[5,5],[4,5],[4,6]],[[6,6],[5,6],[5,7],[4,8]],[[7,7],[6,7],[6,8],[5,9]],[[8,8],[7,8],[7,9],[6,10]],[[9,9],[8,9],[8,10],[7,11]],[[10,10],[9,10],[9,11],[8,12]]][b];}
function tenTrain(s=0){const b=tenBand(s),k=[3,3,3,4,5,6,7][b],r=[2,3,3,5,6,7,8][b]; // 41–60: dört tren
 const trains=b===2?(s===0?3:4):b===1?3:r;const weights=[],totals=[];for(let i=0;i<trains;i++){let total=fourRand(Math.max(50,k*10),120),left=total;const row=[];for(let j=0;j<k;j++){const v=j===k-1?left:fourRand(10,left-10*(k-j-1));row.push(v);left-=v;}weights.push(...row);totals.push(total);}return fourPuzzle('train_load',s,trains*k,[trains,k,...totals,...shuffled(weights)]);}
function tenGear(s=0){
 const k=[2,3,4,5,6,7,8][tenBand(s)],limit=s===0?500:1000;
 const pools=tenGearPools.filter(p=>p.product<=limit&&p.options.length>=k);
 const {product,options}=pools[fourRand(0,pools.length-1)];
 const ts=shuffled(options).slice(0,k);
 return fourPuzzle('gear_balance',s,k-1,[k,product/ts[0],...ts]);
}
function tenPipe(s=0){const b=tenBand(s),k=s===0?3:[2,3,4,5,6,7,8][b],branches=Array.from({length:k},()=>b===0?2:b===1||s===0?fourRand(2,5):[2,3,3,5,5,6,7][b]);const main=branches.map(c=>fourRand(Math.ceil(20/c),Math.floor(120/c))*c);const order=shuffled(Array.from({length:k},(_,i)=>i)),available=branches.map(c=>shuffled(Array.from({length:c},(_,i)=>i)));const pairs=[];for(let j=0;j<k-1;j++){const a=order[j],d=order[j+1];pairs.push(a,available[a].pop(),d,available[d].pop());}return fourPuzzle('pipe_flow',s,k-1,[k,...branches.flatMap((c,i)=>[c,main[i]]),...pairs]);}
function tenCircuit(s=0){const b=tenBand(s),k=s===0?8:[4,7,8,15,20,25,30][b],serial=s===0||b===2?fourRand(3,5):Math.round(k/2);let groups=shuffled(Array.from({length:k},(_,i)=>i<serial?1:fourRand(4,8)));return fourPuzzle('circuit_resistance',s,1,[k,...groups.flatMap(c=>[c,c===1?fourRand(5,40):c*fourRand(Math.ceil(5/c),Math.floor(40/c))])]);}
function tenRect(s=0){const dims=tenDims(s,'rectangle_fit');const [w,h]=dims[fourRand(0,dims.length-1)];const source=tenRectTemplates[`${w}x${h}`];const t=source[fourRand(0,source.length-1)];const pieces=shuffled(t.map(a=>[a[2],a[3]]));return fourPuzzle('rectangle_fit',s,pieces.length,[w,h,...pieces.flat()]);}
const tenRankingTemplates={"4":[[[3,0,3,3],[3,2,0,2],[0,3,3,2],[0,2,0,0]],[[2,3,3,0],[0,0,2,3],[3,0,0,0],[2,3,2,3]],[[2,0,0,3],[2,2,3,2],[2,3,3,2],[2,2,0,0]],[[2,3,3,0],[2,2,0,2],[2,0,0,2],[2,2,3,3]],[[2,0,2,2],[2,3,3,2],[2,3,0,0],[2,0,2,3]]],"6":[[[0,0,0,2],[2,3,0,3],[3,0,3,0],[2,0,3,2],[2,3,0,0],[2,3,3,3]],[[2,0,2,0],[2,2,2,3],[0,2,0,3],[3,2,2,0],[2,3,3,3],[2,2,2,0]],[[0,3,0,2],[0,0,3,0],[3,0,0,3],[0,3,3,2],[3,3,2,2],[3,0,2,2]],[[0,2,3,3],[3,3,3,0],[3,2,0,2],[0,2,0,0],[3,2,3,2],[0,0,0,3]],[[2,0,0,0],[2,0,2,2],[2,3,2,0],[3,3,0,3],[0,0,3,2],[2,3,3,3]]],"8":[[[2,0,0,2],[3,3,3,0],[2,0,2,3],[0,0,2,0],[3,0,0,2],[2,3,0,3],[2,3,3,3],[0,3,3,0]],[[3,0,3,0],[3,2,3,3],[3,3,3,0],[0,2,3,3],[2,2,0,3],[0,0,0,3],[0,2,0,0],[2,3,0,0]],[[0,0,0,0],[0,2,2,2],[3,0,3,3],[3,3,3,2],[2,2,2,2],[0,3,0,0],[3,2,3,2],[2,2,0,3]],[[2,0,3,2],[3,3,3,2],[0,3,0,3],[3,0,3,2],[0,3,0,0],[3,3,3,0],[0,0,0,2],[2,0,0,3]],[[0,2,2,3],[3,2,2,3],[0,2,0,0],[2,2,2,0],[2,0,2,0],[2,2,2,2],[3,3,3,2],[2,2,2,3]]],"10":[[[2,2,3,0],[0,3,3,3],[3,2,0,0],[0,2,0,2],[3,0,0,0],[0,0,0,2],[0,3,3,0],[2,3,3,3],[3,0,2,3],[3,2,2,3]],[[2,3,0,2],[3,0,0,2],[0,3,3,3],[2,0,0,2],[2,3,3,2],[0,0,0,0],[2,0,3,3],[3,0,3,0],[3,3,3,3],[0,3,0,0]],[[2,0,3,0],[0,2,0,0],[3,2,0,3],[0,3,0,3],[3,2,3,3],[2,2,3,3],[0,2,2,0],[0,3,3,3],[3,0,0,0],[3,2,2,0]],[[3,0,3,3],[2,3,0,0],[0,0,0,0],[0,3,2,3],[2,0,0,0],[2,3,3,3],[3,3,3,3],[3,0,0,3],[2,3,2,0],[0,0,3,0]],[[0,0,0,2],[3,3,3,2],[0,3,2,3],[0,2,3,0],[3,0,3,0],[0,0,0,3],[0,2,2,0],[3,0,2,2],[3,3,0,3],[3,3,2,2]]],"12":[[[3,3,0,3],[3,2,3,3],[0,3,3,2],[3,3,0,0],[3,2,3,2],[0,0,0,3],[2,0,2,0],[0,0,0,0],[3,3,3,3],[0,0,0,2],[0,3,2,2],[2,0,3,0]],[[3,3,2,2],[0,0,2,0],[3,3,3,0],[3,3,2,3],[0,0,3,3],[2,3,2,0],[3,0,2,0],[0,0,0,0],[0,0,0,3],[2,3,0,3],[3,3,3,3],[0,0,2,2]],[[3,3,3,3],[0,0,0,0],[2,3,3,0],[0,0,0,3],[3,2,3,2],[3,2,3,3],[0,2,0,3],[2,2,0,0],[0,2,0,0],[3,0,3,3],[0,3,3,0],[3,2,0,2]],[[0,0,0,2],[3,3,3,0],[3,0,0,2],[3,2,3,3],[0,2,2,0],[0,3,0,3],[0,0,0,0],[3,3,2,2],[0,2,3,2],[3,3,3,3],[3,2,3,0],[0,0,0,3]],[[3,3,3,3],[2,0,0,2],[2,0,0,0],[2,3,0,3],[0,3,2,0],[3,2,2,3],[3,0,3,0],[0,3,3,3],[3,2,3,3],[0,0,0,0],[2,3,0,2],[0,0,3,0]]],"14":[[[3,0,0,0,3],[0,2,0,2,0],[2,3,2,0,0],[0,3,3,3,2],[0,0,2,0,0],[3,2,2,3,3],[2,0,2,2,2],[3,3,2,2,2],[3,3,2,3,3],[3,3,3,3,3],[2,0,2,3,2],[0,0,2,0,3],[2,3,3,2,0],[0,0,0,0,0]],[[0,0,0,2,0],[2,0,3,2,2],[0,3,0,0,0],[2,2,2,2,3],[0,2,0,0,2],[3,2,0,0,3],[3,3,3,3,3],[3,3,2,3,3],[3,0,3,0,0],[0,0,0,0,0],[3,2,0,2,0],[2,2,3,3,3],[2,2,3,3,0],[0,3,3,3,3]],[[2,2,3,3,3],[0,0,0,0,0],[3,3,3,0,0],[2,0,3,3,3],[2,0,0,3,0],[3,3,3,3,2],[0,2,0,0,2],[2,3,0,3,2],[2,0,0,0,0],[3,0,0,0,3],[3,3,3,3,3],[0,3,3,3,3],[0,0,3,0,0],[2,3,0,0,2]],[[0,0,0,2,2],[0,0,0,0,0],[3,3,0,0,3],[0,3,3,3,3],[3,2,3,3,3],[0,0,2,0,3],[0,2,0,0,0],[3,3,2,3,0],[3,3,3,3,3],[2,2,0,3,3],[0,3,0,0,0],[2,0,3,2,0],[3,0,3,0,0],[3,2,3,3,2]],[[2,3,2,3,3],[0,2,3,2,2],[3,3,3,0,2],[0,0,0,0,0],[0,0,0,2,0],[3,2,3,0,2],[3,3,3,3,2],[2,2,2,3,3],[0,3,2,0,0],[3,3,3,3,3],[2,0,0,3,2],[2,0,2,0,2],[0,2,0,3,3],[3,0,0,0,0]]],"20":[[[0,0,0,0,0,0,0],[2,3,3,2,3,2,3],[0,0,0,0,0,3,0],[0,3,2,2,0,2,0],[3,3,3,3,3,2,2],[0,0,0,2,0,2,0],[2,2,0,0,2,3,3],[0,0,0,0,2,3,0],[3,3,3,2,3,3,3],[0,2,2,2,0,0,0],[3,3,2,3,3,0,2],[0,3,3,2,0,2,0],[3,0,2,0,0,0,2],[3,0,0,0,2,3,0],[0,2,2,3,3,2,3],[0,3,2,2,3,0,3],[3,0,3,3,2,3,3],[3,3,3,3,3,3,3],[3,2,2,2,3,0,2],[3,0,2,3,0,0,3]],[[3,3,3,3,2,3,3],[3,3,3,3,0,0,2],[0,3,2,3,2,2,3],[0,0,0,0,2,3,0],[3,3,3,3,3,3,3],[0,3,2,3,3,0,2],[2,2,2,3,0,0,2],[3,3,3,3,3,3,0],[0,0,0,0,0,2,2],[3,3,3,0,2,3,3],[2,2,3,3,3,3,3],[2,2,0,0,0,2,0],[2,2,0,3,2,0,3],[2,0,2,0,3,0,0],[3,2,3,3,2,3,0],[3,0,0,0,0,0,0],[0,2,2,0,2,0,2],[2,0,2,0,2,2,2],[0,0,0,0,3,3,3],[0,0,0,0,0,0,0]],[[3,2,3,2,3,2,3],[0,0,0,2,3,3,0],[2,2,0,3,2,0,0],[2,3,3,3,3,3,3],[2,2,3,3,2,2,0],[2,0,3,0,0,0,0],[2,2,3,3,2,3,0],[0,3,3,2,2,0,3],[0,3,2,0,2,0,3],[0,0,0,0,0,2,0],[3,0,0,2,2,2,3],[2,3,3,3,3,2,3],[3,3,3,0,2,2,3],[3,3,2,3,0,3,3],[0,0,0,0,0,0,0],[0,0,0,0,3,0,0],[3,3,0,3,0,2,0],[0,0,0,0,2,2,3],[3,0,0,0,0,3,0],[3,3,3,3,3,3,3]],[[3,3,3,3,2,3,3],[2,3,3,2,2,3,3],[0,0,0,3,3,0,0],[3,0,0,2,2,2,3],[3,3,3,3,3,3,3],[2,0,0,3,2,3,0],[0,2,3,0,0,3,3],[2,0,3,2,3,0,3],[2,2,2,0,2,3,3],[0,2,2,3,2,0,0],[0,3,3,2,3,2,3],[0,3,0,0,0,2,3],[0,0,0,2,2,0,0],[3,2,3,3,3,3,2],[2,0,0,0,0,0,0],[0,0,0,0,0,0,0],[3,3,3,3,2,3,0],[3,3,3,2,2,0,2],[3,0,0,0,2,2,0],[2,3,0,0,0,0,0]],[[3,3,3,3,2,2,3],[3,0,0,3,0,0,3],[0,0,0,0,0,0,0],[0,0,2,0,2,2,0],[2,3,3,3,3,0,3],[3,2,3,2,0,2,0],[3,0,0,2,0,0,0],[0,3,2,3,0,2,0],[0,0,0,0,0,0,2],[2,2,3,0,3,3,2],[0,3,2,0,3,3,2],[2,2,0,3,3,3,3],[0,0,0,0,2,3,2],[3,0,0,0,0,3,2],[0,0,3,0,0,0,0],[3,3,3,3,3,3,3],[3,3,2,2,3,3,2],[2,2,3,2,2,0,0],[0,3,0,3,3,2,3],[3,3,3,3,3,2,3]]]};
function tenRanking(s=0){const b=tenBand(s),k=[4,6,8,10,12,14,20][b],weeks=b===5?5:b===6?7:4; // 14/20 distinct totals mathematically require extra weeks.
 // Each team has a real opponent in every week. Local search minimizes tied totals.
 for(let attempt=0;attempt<12;attempt++){
  const lineup=shuffled(Array.from({length:k},(_,i)=>i)),matches=[];let rr=lineup.slice();
  for(let w=0;w<weeks;w++){for(let j=0;j<k/2;j++)matches.push([rr[j],rr[k-1-j],w,fourRand(0,2)]);rr=[rr[0],rr[k-1],...rr.slice(1,k-1)];}
  const scores=Array(k).fill(0),points=[[3,0],[2,2],[0,3]];for(const [a,c,,v] of matches){scores[a]+=points[v][0];scores[c]+=points[v][1];}
  const cost=()=>k-new Set(scores).size;
  let error=cost();for(let i=0;i<5000&&error;i++){
    const m=matches[fourRand(0,matches.length-1)],a=m[0],c=m[1],old=m[3],v=(old+fourRand(1,2))%3;
    scores[a]+=points[v][0]-points[old][0];scores[c]+=points[v][1]-points[old][1];let next=cost();
    if(next<=error || (i%1000<700&&fourRand(0,999)<25)){m[3]=v;error=next;}else{scores[a]+=points[old][0]-points[v][0];scores[c]+=points[old][1]-points[v][1];}
  }
  if(!error){const rows=Array.from({length:k},()=>Array(weeks).fill(0));for(const [a,c,w,v] of matches){rows[a][w]=points[v][0];rows[c][w]=points[v][1];}return fourPuzzle('team_ranking',s,k,[k,weeks,...rows.flat()]);}
 }
 // Valid closed-league fallback; independent permutations of teams and weeks preserve actual weekly match feasibility.
 const examples=tenRankingTemplates[k],chosen=examples[fourRand(0,examples.length-1)],perm=shuffled(Array.from({length:weeks},(_,i)=>i));const rows=shuffled(chosen).map(r=>perm.map(i=>r[i]));return fourPuzzle('team_ranking',s,k,[k,weeks,...rows.flat()]);
}
function tenOrient(a,b,c){return (b[0]-a[0])*(c[1]-a[1])-(b[1]-a[1])*(c[0]-a[0]);}
function tenOn(a,b,c){return tenOrient(a,b,c)===0&&c[0]>=Math.min(a[0],b[0])&&c[0]<=Math.max(a[0],b[0])&&c[1]>=Math.min(a[1],b[1])&&c[1]<=Math.max(a[1],b[1]);}
function tenCross(a,b,c,d){const x=tenOrient(a,b,c),y=tenOrient(a,b,d),z=tenOrient(c,d,a),w=tenOrient(c,d,b);return (x*y<0&&z*w<0)||tenOn(a,b,c)||tenOn(a,b,d)||tenOn(c,d,a)||tenOn(c,d,b);}
function tenPlanar(points,edges){if(new Set(points.map(a=>a.join(','))).size!==points.length)return false;for(let i=0;i<edges.length;i++){const [a,b]=edges[i];if(points.some((v,j)=>j!==a&&j!==b&&tenOn(points[a],points[b],v)))return false;for(let j=0;j<i;j++){const [c,d]=edges[j];if(a===c||a===d||b===c||b===d)continue;if(tenCross(points[a],points[b],points[c],points[d]))return false;}}return true;}
function tenKnot(s=0){const k=[8,10,12,14,16,18,20][tenBand(s)],edges=[];for(let i=0;i<k;i++)edges.push([i,(i+1)%k]);const circle=Array.from({length:k},(_,i)=>[Math.round(500+420*Math.cos(2*Math.PI*i/k)),Math.round(500+420*Math.sin(2*Math.PI*i/k))]);const chords=[];for(let a=0;a<k;a++)for(let b=a+2;b<k;b++)if(a!==0||b!==k-1)chords.push([a,b]);for(const chord of shuffled(chords)){if(edges.length>=2*k-3)break;if(tenPlanar(circle,[...edges,chord]))edges.push(chord);}let initial;do{initial=shuffled(circle);}while(tenPlanar(initial,edges));return fourPuzzle('knot_solver',s,k*2,[k,...initial.flat(),...edges.flat()]);}
// Four orthogonal neighbors only. A diagonal zero is useful because its own
// orthogonal neighborhood covers the two intervening neighbors of a clue.
function tenMineNeighbors(id,w,h){
 const x=id%w,y=Math.floor(id/w),res=[];
 if(y>0)res.push(id-w);if(y+1<h)res.push(id+w);
 if(x>0)res.push(id-1);if(x+1<w)res.push(id+1);
 return res;
}
// IDs 1..100: the 100 visual combinations; 101..107: positive-number examples;
// 108..111: zero-supported 3, 2, 1 and saturated 4 examples.
// Each assignment was derived from the four-direction clue equations.
const tenMineTemplates = [
 {"id":1,"clues":[[0,1,2],[1,1,3]],"neighbors":[[0,0],[0,2],[1,0],[1,2],[2,1]],"solutions":[31],"edges":"L","w":3,"h":3},
 {"id":2,"clues":[[1,1,2],[1,2,2]],"neighbors":[[0,1],[0,2],[1,0],[1,3]],"solutions":[15],"edges":"R","w":2,"h":4},
 {"id":3,"clues":[[1,1,1],[1,3,3]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[2,1],[2,3]],"solutions":[42],"edges":"B","w":3,"h":4},
 {"id":4,"clues":[[1,0,2],[1,2,1]],"neighbors":[[0,0],[0,2],[1,1],[1,3]],"solutions":[5],"edges":"TR","w":2,"h":4},
 {"id":5,"clues":[[0,1,3],[1,2,2]],"neighbors":[[0,0],[0,2],[1,1],[1,3],[2,2]],"solutions":[7],"edges":"L","w":3,"h":4},
 {"id":6,"clues":[[3,0,2],[1,1,1],[3,1,3]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,1],[3,2],[4,0],[4,1]],"solutions":[248],"edges":"TR","w":5,"h":3},
 {"id":7,"clues":[[0,0,2],[2,0,1],[4,0,2]],"neighbors":[[0,1],[1,0],[2,1],[3,0],[4,1],[5,0]],"solutions":[51],"edges":"TLR","w":6,"h":2},
 {"id":8,"clues":[[1,0,3],[1,2,3],[0,3,3]],"neighbors":[[0,0],[0,2],[0,4],[1,1],[1,3],[2,0],[2,2]],"solutions":[63],"edges":"TL","w":3,"h":5},
 {"id":9,"clues":[[1,1,1],[2,2,3],[1,3,3]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[2,1],[2,3],[3,2]],"solutions":[106],"edges":"BL","w":4,"h":4},
 {"id":10,"clues":[[1,1,1],[1,3,4],[3,3,4]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[1,4],[2,1],[2,3],[3,2],[3,4],[4,3]],"solutions":[986],"edges":"BR","w":5,"h":5},
 {"id":11,"clues":[[1,1,2],[2,2,2],[3,3,3]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[3,2],[4,3]],"solutions":[115],"edges":"BR","w":5,"h":4},
 {"id":12,"clues":[[3,1,4],[1,2,3],[2,2,2]],"neighbors":[[0,2],[1,1],[1,3],[2,1],[2,3],[3,0],[3,2],[4,1]],"solutions":[239],"edges":"L","w":5,"h":4},
 {"id":13,"clues":[[1,1,1],[3,1,4],[5,1,1]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[3,2],[4,1],[5,0],[5,2]],"solutions":[120],"edges":"BLR","w":6,"h":3},
 {"id":14,"clues":[[1,1,4],[1,3,4],[2,4,2]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[1,4],[2,1],[2,3],[2,5],[3,4]],"solutions":[127],"edges":"TBR","w":4,"h":6},
 {"id":15,"clues":[[2,1,2],[1,2,2],[3,2,2]],"neighbors":[[0,2],[1,1],[2,0],[2,2],[3,1]],"solutions":[25],"edges":"BR","w":4,"h":3},
 {"id":16,"clues":[[1,1,3],[2,1,3],[3,2,2]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,2],[3,1],[3,3],[4,2]],"solutions":[63],"edges":"L","w":5,"h":4},
 {"id":17,"clues":[[0,1,2],[0,2,1],[1,2,1]],"neighbors":[[0,0],[0,3],[1,1],[1,3],[2,2]],"solutions":[7],"edges":"L","w":3,"h":4},
 {"id":18,"clues":[[1,1,3],[0,2,3],[2,2,4]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[2,1],[2,3],[3,2]],"solutions":[123],"edges":"L","w":4,"h":4},
 {"id":19,"clues":[[0,1,3],[0,3,1],[0,4,1]],"neighbors":[[0,0],[0,2],[1,1],[1,3],[1,4]],"solutions":[23],"edges":"BL","w":2,"h":5},
 {"id":20,"clues":[[4,1,4],[1,2,4],[3,2,3]],"neighbors":[[0,2],[1,1],[1,3],[2,2],[3,1],[3,3],[4,0],[4,2],[5,1]],"solutions":[479],"edges":"LR","w":6,"h":4},
 {"id":21,"clues":[[3,1,2],[2,2,2],[1,3,4]],"neighbors":[[0,3],[1,2],[1,4],[2,1],[2,3],[3,0],[3,2],[4,1]],"solutions":[183],"edges":"BL","w":5,"h":5},
 {"id":22,"clues":[[0,1,2],[1,1,1],[1,3,4]],"neighbors":[[0,0],[0,2],[0,3],[1,0],[1,2],[1,4],[2,1],[2,3]],"solutions":[183],"edges":"BL","w":3,"h":5},
 {"id":23,"clues":[[0,1,1],[0,3,3],[2,3,4]],"neighbors":[[0,0],[0,2],[0,4],[1,1],[1,3],[2,2],[2,4],[3,3]],"solutions":[246],"edges":"TL","w":4,"h":5},
 {"id":24,"clues":[[0,1,1],[1,1,1],[0,2,1]],"neighbors":[[0,0],[1,0],[1,2],[2,1]],"solutions":[5],"edges":"BL","w":3,"h":3},
 {"id":25,"clues":[[2,0,3],[0,2,1],[2,2,4]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[2,1],[2,3],[3,0],[3,2]],"solutions":[252],"edges":"TL","w":4,"h":4},
 {"id":26,"clues":[[3,0,1],[1,1,4],[3,1,1]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,1],[3,2]],"solutions":[31],"edges":"TR","w":4,"h":3},
 {"id":27,"clues":[[1,1,3],[1,2,2],[2,3,3]],"neighbors":[[0,1],[0,2],[1,0],[1,3],[2,1],[2,2],[3,3]],"solutions":[125],"edges":"B","w":4,"h":4},
 {"id":28,"clues":[[1,0,1],[3,0,2],[4,0,1]],"neighbors":[[0,0],[1,1],[2,0],[3,1],[4,1]],"solutions":[28],"edges":"TR","w":5,"h":2},
 {"id":29,"clues":[[2,1,2],[3,1,0],[1,2,4]],"neighbors":[[0,2],[1,1],[1,3],[2,0],[2,2],[3,0],[3,2],[4,1]],"solutions":[23],"edges":"R","w":5,"h":4},
 {"id":30,"clues":[[1,1,0],[2,1,3],[1,2,1]],"neighbors":[[0,1],[0,2],[1,0],[1,3],[2,0],[2,2],[3,1]],"solutions":[112],"edges":"","w":4,"h":4},
 {"id":31,"clues":[[1,1,1],[3,1,0],[2,2,1]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[3,2],[4,1]],"solutions":[4],"edges":"BR","w":5,"h":3},
 {"id":32,"clues":[[1,1,4],[1,3,3],[3,3,0]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[1,4],[2,1],[2,3],[3,2],[3,4],[4,3]],"solutions":[63],"edges":"BL","w":5,"h":5},
 {"id":33,"clues":[[1,1,0],[3,1,3],[4,2,3]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[3,2],[4,1],[4,3]],"solutions":[240],"edges":"R","w":5,"h":4},
 {"id":34,"clues":[[1,1,2],[3,1,0],[1,2,2]],"neighbors":[[0,1],[0,2],[1,0],[2,1],[2,2],[3,0],[3,2]],"solutions":[23],"edges":"BR","w":4,"h":3},
 {"id":35,"clues":[[1,1,4],[3,1,1],[4,1,0]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[3,2],[4,0],[4,2]],"solutions":[15],"edges":"BR","w":5,"h":3},
 {"id":36,"clues":[[1,0,1],[2,1,0],[3,2,2]],"neighbors":[[0,0],[1,1],[2,0],[2,2],[3,1],[3,3],[4,2]],"solutions":[97],"edges":"TR","w":5,"h":4},
 {"id":37,"clues":[[0,1,0],[2,1,2],[4,1,3]],"neighbors":[[0,0],[1,1],[2,0],[3,1],[4,0],[5,1]],"solutions":[60],"edges":"BLR","w":6,"h":2},
 {"id":38,"clues":[[1,1,2],[2,1,2],[2,2,0]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,3],[3,1],[3,2]],"solutions":[43],"edges":"","w":4,"h":4},
 {"id":39,"clues":[[3,1,4],[1,3,0],[3,3,1]],"neighbors":[[0,3],[1,2],[1,4],[2,1],[2,3],[3,0],[3,2],[3,4],[4,1],[4,3]],"solutions":[360],"edges":"TL","w":5,"h":5},
 {"id":40,"clues":[[1,0,0],[1,2,3],[1,4,4]],"neighbors":[[0,0],[0,2],[0,4],[1,1],[1,3],[1,5],[2,0],[2,2],[2,4]],"solutions":[438],"edges":"TBR","w":3,"h":6},
 {"id":41,"clues":[[1,1,1],[3,1,3],[1,2,0]],"neighbors":[[0,1],[0,2],[1,0],[1,3],[2,1],[2,2],[3,0],[3,2]],"solutions":[208],"edges":"R","w":4,"h":4},
 {"id":42,"clues":[[1,1,0],[2,2,2],[1,3,1]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[1,4],[2,1],[2,3],[3,2]],"solutions":[192],"edges":"BL","w":4,"h":5},
 {"id":43,"clues":[[2,0,1],[4,0,1],[1,1,0]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[4,1],[5,0]],"solutions":[16],"edges":"TLR","w":6,"h":3},
 {"id":44,"clues":[[1,1,3],[2,1,0],[3,2,2]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,2],[3,1],[3,3],[4,2]],"solutions":[199],"edges":"R","w":5,"h":4},
 {"id":45,"clues":[[1,1,4],[1,3,2],[2,4,0]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[1,4],[2,1],[2,3],[2,5],[3,4]],"solutions":[47],"edges":"TBL","w":4,"h":6},
 {"id":46,"clues":[[1,0,1],[3,0,3],[2,1,3],[3,2,4]],"neighbors":[[0,0],[1,1],[2,0],[2,2],[3,1],[3,3],[4,0],[4,2]],"solutions":[252],"edges":"TR","w":5,"h":4},
 {"id":47,"clues":[[1,1,4],[2,2,2],[3,2,2],[1,3,2]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[2,1],[2,3],[3,1],[3,3]],"solutions":[223],"edges":"BR","w":4,"h":4},
 {"id":48,"clues":[[1,0,1],[2,0,1],[1,1,3],[3,1,3]],"neighbors":[[0,0],[0,1],[1,2],[2,1],[3,0],[3,2],[4,1]],"solutions":[111],"edges":"TL","w":5,"h":3},
 {"id":49,"clues":[[0,1,3],[2,1,4],[0,3,1],[2,3,1]],"neighbors":[[0,0],[0,2],[0,4],[1,1],[1,3],[2,0],[2,2],[2,4],[3,1],[3,3]],"solutions":[363],"edges":"BL","w":4,"h":5},
 {"id":50,"clues":[[2,1,1],[3,1,3],[2,3,4],[1,4,4]],"neighbors":[[0,4],[1,1],[1,3],[1,5],[2,0],[2,2],[2,4],[3,0],[3,2],[3,3],[4,1]],"solutions":[2029],"edges":"TBL","w":5,"h":6},
 {"id":51,"clues":[[0,1,2],[2,1,3],[1,2,2],[1,4,4]],"neighbors":[[0,0],[0,2],[0,4],[1,1],[1,3],[1,5],[2,0],[2,2],[2,4],[3,1]],"solutions":[893],"edges":"TBL","w":4,"h":6},
 {"id":52,"clues":[[0,1,2],[0,3,2],[1,4,2],[2,4,2]],"neighbors":[[0,0],[0,2],[0,4],[1,1],[1,3],[2,3],[3,4]],"solutions":[125],"edges":"BL","w":4,"h":5},
 {"id":53,"clues":[[1,1,1],[0,2,1],[1,2,1],[3,2,1]],"neighbors":[[0,1],[1,0],[2,1],[2,2],[3,1],[4,2]],"solutions":[9],"edges":"BL","w":5,"h":3},
 {"id":54,"clues":[[1,1,1],[2,1,3],[0,2,2],[1,2,1]],"neighbors":[[0,1],[0,3],[1,0],[1,3],[2,0],[2,2],[3,1]],"solutions":[115],"edges":"L","w":4,"h":4},
 {"id":55,"clues":[[1,0,3],[1,2,1],[2,2,3],[1,4,3]],"neighbors":[[0,0],[0,2],[0,4],[1,1],[1,3],[1,5],[2,0],[2,1],[2,3],[2,4],[3,2]],"solutions":[2029],"edges":"TB","w":4,"h":6},
 {"id":56,"clues":[[3,1,2],[2,2,4],[1,3,2],[2,4,1]],"neighbors":[[0,3],[1,2],[1,4],[2,1],[2,3],[3,0],[3,2],[3,4]],"solutions":[90],"edges":"BR","w":4,"h":5},
 {"id":57,"clues":[[3,0,2],[1,1,1],[3,1,3],[2,2,2]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,1],[2,3],[3,2],[4,0],[4,1]],"solutions":[472],"edges":"TR","w":5,"h":4},
 {"id":58,"clues":[[1,1,1],[2,2,2],[1,3,2],[2,4,2]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[1,4],[2,1],[2,3]],"solutions":[112],"edges":"BR","w":3,"h":5},
 {"id":59,"clues":[[1,0,2],[1,1,1],[2,1,1],[1,2,2]],"neighbors":[[0,0],[0,1],[0,2],[1,3],[2,0],[2,2],[3,1]],"solutions":[31],"edges":"TR","w":4,"h":4},
 {"id":60,"clues":[[0,0,1],[1,0,2],[2,1,4],[0,2,1]],"neighbors":[[0,1],[0,3],[1,1],[1,2],[2,0],[2,2],[3,1]],"solutions":[117],"edges":"TL","w":4,"h":4},
 {"id":61,"clues":[[1,1,4],[3,1,3],[5,1,2],[4,2,4]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[3,2],[4,1],[4,3],[5,0],[5,2]],"solutions":[751],"edges":"TLR","w":6,"h":4},
 {"id":62,"clues":[[3,0,1],[1,1,4],[3,1,1],[1,3,4]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[1,4],[2,0],[2,1],[2,3],[3,2]],"solutions":[255],"edges":"TR","w":4,"h":5},
 {"id":63,"clues":[[2,0,1],[4,0,1],[1,1,3],[2,2,1]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[3,0],[3,2],[4,1]],"solutions":[135],"edges":"TR","w":5,"h":4},
 {"id":64,"clues":[[1,1,2],[3,1,3],[5,1,3],[0,2,3]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[2,1],[3,0],[3,2],[4,1],[5,0],[5,2]],"solutions":[1003],"edges":"LR","w":6,"h":4},
 {"id":65,"clues":[[1,1,4],[2,2,3],[2,3,3],[1,4,2]],"neighbors":[[0,1],[0,4],[1,0],[1,2],[1,3],[1,5],[2,1],[2,4],[3,2],[3,3]],"solutions":[989],"edges":"TBR","w":4,"h":6},
 {"id":66,"clues":[[2,0,2],[1,1,1],[3,1,1],[2,2,1]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[3,0],[3,2],[4,1]],"solutions":[50],"edges":"TL","w":5,"h":4},
 {"id":67,"clues":[[1,1,4],[4,2,4],[1,3,2],[3,3,4]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[1,4],[2,1],[2,3],[3,2],[3,4],[4,1],[4,3],[5,2]],"solutions":[4077],"edges":"BLR","w":6,"h":5},
 {"id":68,"clues":[[1,1,4],[0,2,2],[0,4,1],[1,4,3]],"neighbors":[[0,1],[0,3],[0,5],[1,0],[1,2],[1,3],[1,5],[2,1],[2,4]],"solutions":[509],"edges":"TBL","w":3,"h":6},
 {"id":69,"clues":[[4,0,2],[3,1,4],[2,2,4],[1,3,2]],"neighbors":[[0,3],[1,2],[1,4],[2,1],[2,3],[3,0],[3,2],[4,1]],"solutions":[250],"edges":"TR","w":5,"h":5},
 {"id":70,"clues":[[2,1,4],[0,3,1],[1,3,1],[2,3,1]],"neighbors":[[0,2],[1,1],[1,2],[2,0],[2,2],[3,1],[3,3]],"solutions":[63],"edges":"BL","w":4,"h":4},
 {"id":71,"clues":[[4,0,1],[4,2,2],[1,3,4],[3,3,4]],"neighbors":[[0,3],[1,2],[1,4],[2,3],[3,0],[3,2],[3,4],[4,1],[4,3]],"solutions":[383],"edges":"TR","w":5,"h":5},
 {"id":72,"clues":[[4,1,3],[1,2,3],[3,2,3],[3,4,4]],"neighbors":[[0,2],[1,1],[1,3],[2,2],[2,4],[3,1],[3,3],[3,5],[4,0],[4,2],[4,4]],"solutions":[2039],"edges":"TBR","w":5,"h":6},
 {"id":73,"clues":[[1,1,4],[3,1,4],[2,2,3],[4,2,4]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[3,0],[3,2],[4,1],[4,3],[5,2]],"solutions":[1007],"edges":"BLR","w":6,"h":4},
 {"id":74,"clues":[[3,1,2],[1,2,1],[2,2,3],[1,4,3]],"neighbors":[[0,2],[0,4],[1,1],[1,3],[2,1],[2,3],[2,4],[3,0],[3,2],[4,1]],"solutions":[378],"edges":"BL","w":5,"h":5},
 {"id":75,"clues":[[3,1,4],[5,1,1],[2,2,4],[1,3,4]],"neighbors":[[0,3],[1,2],[1,4],[2,1],[2,3],[3,0],[3,2],[4,1],[5,0],[5,2]],"solutions":[255],"edges":"BLR","w":6,"h":5},
 {"id":76,"clues":[[1,1,4],[0,3,0],[1,3,1],[0,5,0]],"neighbors":[[0,1],[0,2],[0,4],[1,0],[1,2],[1,4],[1,5],[2,1],[2,3]],"solutions":[153],"edges":"TBL","w":3,"h":6},
 {"id":77,"clues":[[1,1,4],[5,1,0],[2,2,2],[4,2,0]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[3,2],[4,1],[4,3],[5,0],[5,2]],"solutions":[15],"edges":"TLR","w":6,"h":4},
 {"id":78,"clues":[[2,1,4],[1,2,3],[0,4,0],[1,4,0]],"neighbors":[[0,2],[0,3],[1,1],[1,3],[2,0],[2,2],[2,4],[3,1]],"solutions":[181],"edges":"BL","w":4,"h":5},
 {"id":79,"clues":[[2,1,2],[0,2,0],[1,2,3],[1,4,3]],"neighbors":[[0,1],[0,3],[0,4],[1,1],[1,3],[2,0],[2,2],[2,4],[3,1]],"solutions":[220],"edges":"BL","w":4,"h":5},
 {"id":80,"clues":[[1,0,1],[3,0,3],[4,1,3],[5,1,0]],"neighbors":[[0,0],[1,1],[2,0],[3,1],[4,0],[4,2],[5,0],[5,2]],"solutions":[60],"edges":"TLR","w":6,"h":3},
 {"id":81,"clues":[[1,1,3],[3,1,4],[2,2,2],[2,3,0]],"neighbors":[[0,1],[1,0],[1,2],[1,3],[2,1],[2,4],[3,0],[3,2],[3,3],[4,1]],"solutions":[723],"edges":"TR","w":5,"h":5},
 {"id":82,"clues":[[1,1,0],[3,1,2],[5,1,2],[4,2,4]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[3,2],[4,1],[4,3],[5,0],[5,2]],"solutions":[736],"edges":"BLR","w":6,"h":4},
 {"id":83,"clues":[[2,1,3],[3,1,0],[1,2,2],[3,3,0]],"neighbors":[[0,2],[1,1],[1,3],[2,0],[2,2],[2,3],[3,0],[3,2]],"solutions":[26],"edges":"BR","w":4,"h":4},
 {"id":84,"clues":[[1,1,3],[2,1,0],[2,2,1],[3,2,1]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,3],[3,1],[3,3]],"solutions":[71],"edges":"R","w":4,"h":4},
 {"id":85,"clues":[[4,0,1],[2,1,2],[3,1,0],[1,2,4]],"neighbors":[[0,2],[1,1],[1,3],[2,0],[2,2],[3,0],[3,2],[4,1],[5,0]],"solutions":[279],"edges":"TLR","w":6,"h":4},
 {"id":86,"clues":[[0,1,2],[1,2,1],[3,2,0],[0,3,0]],"neighbors":[[0,0],[0,2],[1,1],[1,3],[2,2],[3,1],[3,3],[4,2]],"solutions":[5],"edges":"BL","w":5,"h":4},
 {"id":87,"clues":[[1,1,3],[3,1,1],[1,2,0],[1,3,0]],"neighbors":[[0,1],[0,2],[0,3],[1,0],[1,4],[2,1],[2,2],[2,3],[3,0],[3,2],[4,1]],"solutions":[41],"edges":"TR","w":5,"h":5},
 {"id":88,"clues":[[1,1,0],[2,1,0],[1,2,1],[3,2,1]],"neighbors":[[0,1],[0,2],[1,0],[2,0],[2,2],[3,1],[4,2]],"solutions":[66],"edges":"BR","w":5,"h":3},
 {"id":89,"clues":[[1,1,4],[1,3,3],[3,3,1],[1,4,0]],"neighbors":[[0,1],[0,3],[0,4],[1,0],[1,2],[2,1],[2,3],[2,4],[3,2],[3,4]],"solutions":[123],"edges":"BR","w":4,"h":5},
 {"id":90,"clues":[[1,0,3],[2,1,3],[2,2,0],[2,4,3]],"neighbors":[[0,0],[1,1],[1,2],[1,4],[2,0],[2,3],[2,5],[3,1],[3,2],[3,4]],"solutions":[731],"edges":"TBR","w":4,"h":6},
 {"id":91,"clues":[[1,1,0],[3,1,3],[4,2,4],[3,3,3]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[3,0],[3,2],[4,1],[4,3],[5,2]],"solutions":[1008],"edges":"BLR","w":6,"h":4},
 {"id":92,"clues":[[1,1,3],[3,1,1],[4,1,0],[4,2,2]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[3,2],[4,0],[4,3]],"solutions":[167],"edges":"R","w":5,"h":4},
 {"id":93,"clues":[[1,1,0],[0,2,1],[1,2,2],[3,2,1]],"neighbors":[[0,1],[0,3],[1,0],[1,3],[2,1],[2,2],[3,1],[3,3],[4,2]],"solutions":[42],"edges":"L","w":5,"h":4},
 {"id":94,"clues":[[2,0,2],[0,1,2],[2,1,0],[1,2,2]],"neighbors":[[0,0],[0,2],[1,0],[1,1],[1,3],[2,2],[3,0],[3,1]],"solutions":[87],"edges":"TL","w":4,"h":4},
 {"id":95,"clues":[[1,1,2],[0,2,0],[2,2,2],[1,3,0]],"neighbors":[[0,1],[0,3],[1,0],[1,2],[2,1],[2,3],[3,2]],"solutions":[84],"edges":"BL","w":4,"h":4},
 {"id":96,"clues":[[2,0,1],[1,1,0],[0,2,1],[0,4,1]],"neighbors":[[0,1],[0,3],[0,5],[1,0],[1,2],[1,4],[2,1],[3,0]],"solutions":[130],"edges":"TBL","w":4,"h":6},
 {"id":97,"clues":[[3,1,2],[1,2,3],[3,2,0],[3,3,2]],"neighbors":[[0,2],[1,1],[1,3],[2,1],[2,2],[2,3],[3,0],[3,4]],"solutions":[239],"edges":"TR","w":4,"h":5},
 {"id":98,"clues":[[1,1,4],[3,1,1],[3,3,1],[3,4,0]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[2,4],[3,0],[3,2]],"solutions":[31],"edges":"BR","w":4,"h":5},
 {"id":99,"clues":[[1,1,2],[2,1,2],[2,2,0],[4,2,1]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[3,1],[3,2],[4,1]],"solutions":[91],"edges":"BR","w":5,"h":3},
 {"id":100,"clues":[[3,0,2],[5,0,0],[0,1,1],[2,1,4]],"neighbors":[[0,0],[0,2],[1,1],[2,0],[2,2],[3,1],[4,0],[5,1]],"solutions":[60],"edges":"TLR","w":6,"h":3},
 {"id":101,"clues":[[1,1,3],[2,1,3]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,2],[3,1]],"solutions":[63],"edges":"","w":4,"h":3},
 {"id":102,"clues":[[1,1,4],[2,2,2]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[3,2]],"solutions":[15],"edges":"","w":4,"h":4},
 {"id":103,"clues":[[1,1,4],[3,1,1]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[3,0],[3,2],[4,1]],"solutions":[15],"edges":"","w":5,"h":3},
 {"id":104,"clues":[[1,1,1],[2,2,3]],"neighbors":[[0,1],[1,0],[1,2],[2,1],[2,3],[3,2]],"solutions":[52,56],"edges":"","w":4,"h":4},
 {"id":105,"clues":[[0,0,1],[1,0,2]],"neighbors":[[0,1],[1,1],[2,0]],"solutions":[7],"edges":"TL","w":3,"h":2},
 {"id":106,"clues":[[0,0,2],[1,1,2]],"neighbors":[[0,1],[1,0],[1,2],[2,1]],"solutions":[3],"edges":"TL","w":3,"h":3},
 {"id":107,"clues":[[1,1,1],[2,1,2],[2,2,3]],"neighbors":[[0,1],[1,0],[1,2],[2,0],[2,3],[3,1],[3,2]],"solutions":[124],"edges":"","w":4,"h":4},
 {"id":108,"clues":[[1,0,0],[1,1,3]],"neighbors":[[0,0],[0,1],[1,-1],[1,2],[2,0],[2,1]],"solutions":[42],"edges":"","w":3,"h":3},
 {"id":109,"clues":[[0,0,0],[1,1,2]],"neighbors":[[-1,0],[0,-1],[0,1],[1,0],[1,2],[2,1]],"solutions":[48],"edges":"","w":3,"h":3},
 {"id":110,"clues":[[0,0,0],[1,1,1],[2,1,0]],"neighbors":[[-1,0],[0,-1],[0,1],[1,0],[1,2],[2,0],[2,2],[3,1]],"solutions":[16],"edges":"","w":3,"h":3},
 {"id":111,"clues":[[1,1,4]],"neighbors":[[0,1],[1,0],[1,2],[2,1]],"solutions":[15],"edges":"","w":3,"h":3}
];
const tenMinePlacementCache = new Map();
// Every clue and its entire real neighborhood must match the original geometry.
function tenMinePlacements(w,h){
 const key=`${w}x${h}`;if(tenMinePlacementCache.has(key))return tenMinePlacementCache.get(key);
 const size=w*h, near=Array.from({length:size},(_,i)=>tenMineNeighbors(i,w,h)), byCell=Array.from({length:size},()=>[]), all=[],seen=new Set();
 for(const t of tenMineTemplates){
  for(let transform=0;transform<8;transform++){
   const tr=([x,y])=>{if(transform&4)[x,y]=[y,x];return [(transform&1)?-x:x,(transform&2)?-y:y];};
   const c=t.clues.map(p=>[...tr(p),p[2]]),u=t.neighbors.map(tr),pts=[...c,...u];
   const minX=Math.min(...pts.map(p=>p[0])),maxX=Math.max(...pts.map(p=>p[0])),minY=Math.min(...pts.map(p=>p[1])),maxY=Math.max(...pts.map(p=>p[1]));
   for(let y=-minY;y<h-maxY;y++)for(let x=-minX;x<w-maxX;x++){
    const ci=c.map(p=>(p[1]+y)*w+p[0]+x),ui=u.map(p=>(p[1]+y)*w+p[0]+x), footprint=new Set([...ci,...ui]);
    // No new neighbors outside the template may appear (edge/corner rules).
    if(ci.some((id,j)=>near[id].some(v=>!footprint.has(v))||near[id].length!==tenMineTemplateDegree(t,j)))continue;
    for(const mask of t.solutions){
     const fixed=ci.map((id,j)=>[id,c[j][2]]),ids=[...ci,...ui],types=[...ci.map(()=>1),...ui.map((_,j)=>mask&(1<<j)?2:1)];
     // Independently check actual counts, including transformed boundary conditions.
     if(fixed.some(([id,v])=>near[id].filter(n=>types[ids.indexOf(n)]===2).length!==v))continue;
     const sig=ids.map((id,j)=>[id,types[j],j<ci.length?c[j][2]:-1]).sort((a,b)=>a[0]-b[0]).map(v=>v.join(':')).join(',');
     if(seen.has(sig))continue;seen.add(sig);
     const placement={template:t.id,ids,types,fixed};all.push(placement);for(const id of ids)byCell[id].push(placement);
    }
   }
  }
 }
 const byTemplate=new Map();for(const p of all){if(!byTemplate.has(p.template))byTemplate.set(p.template,[]);byTemplate.get(p.template).push(p);}
 const result={near,byCell,all,byTemplate};tenMinePlacementCache.set(key,result);return result;
}
function tenMineTemplateDegree(t,j){const [x,y]=t.clues[j];return 4-Number(x===0&&t.edges.includes('L'))-Number(x===t.w-1&&t.edges.includes('R'))-Number(y===0&&t.edges.includes('T'))-Number(y===t.h-1&&t.edges.includes('B'));}
// Exact overlap inference: A and B share I, with exclusive groups X and Y.
// The allowed interval of sum(I) yields forced values for I, X and Y.
function tenMineDeduce(near,visible){
 const known=new Int8Array(near.length);for(const [id] of visible)known[id]=1;
 let changed=true;
 while(changed){
  changed=false;const equations=[];
  const force=(ids,num)=>{if(num===0||num===ids.length)for(const i of ids){if(known[i]===0){known[i]=num===0?1:2;changed=true;}}};
  for(const [id,value] of visible){const unknown=near[id].filter(i=>known[i]===0),remaining=value-near[id].filter(i=>known[i]===2).length;if(remaining<0||remaining>unknown.length)return null;force(unknown,remaining);if(unknown.length)equations.push([unknown,remaining]);}
  if(changed)continue;
  for(let a=0;a<equations.length&&!changed;a++)for(let b=a+1;b<equations.length&&!changed;b++){
   const [A,ra]=equations[a],[B,rb]=equations[b],I=A.filter(i=>B.includes(i));if(!I.length)continue;
   const X=A.filter(i=>!B.includes(i)),Y=B.filter(i=>!A.includes(i)),lo=Math.max(0,ra-X.length,rb-Y.length),hi=Math.min(I.length,ra,rb);
   if(lo>hi)return null;
   if(lo===hi){force(I,lo);force(X,ra-lo);force(Y,rb-lo);}
  }
 }
 return known.every(v=>v!==0)?known:null;
}
function tenMineAssemble(w,h,requiredTemplate=null){
 const size=w*h,minFixed=Math.floor(size*.30),maxFixed=Math.floor(size*.50),{near,byCell,all,byTemplate}=tenMinePlacements(w,h);
 const known=new Int8Array(size),clues=new Int8Array(size).fill(-1);let uncovered=size, fixedCount=0,mineCount=0;
 const used=[];const goal=fourRand(Math.max(minFixed,Math.floor(size*.38)),maxFixed);
 function candidate(p){let added=0,newFixed=0,newMines=0;for(let j=0;j<p.ids.length;j++){const i=p.ids[j],type=p.types[j];if(known[i]&&known[i]!==type)return null;if(!known[i]){added++;if(type===2)newMines++;}}for(const [i,v] of p.fixed){if(clues[i]>=0&&clues[i]!==v)return null;if(clues[i]<0)newFixed++;}if(!added||fixedCount+newFixed>maxFixed||fixedCount+newFixed+mineCount+newMines>=size)return null;return [added,newFixed,newMines];}
 function put(p){for(let j=0;j<p.ids.length;j++){const i=p.ids[j];if(!known[i]){uncovered--;known[i]=p.types[j];if(known[i]===2)mineCount++;}}for(const [i,v] of p.fixed)if(clues[i]<0){fixedCount++;clues[i]=v;}used.push(p.template);}
 // Start at a random location/template; remaining cells are covered by compatible patterns.
 const templateIds=[...byTemplate.keys()];
 const seeds=byTemplate.get(requiredTemplate??templateIds[fourRand(0,templateIds.length-1)]);if(!seeds?.length)return null;
 const seed=seeds[fourRand(0,seeds.length-1)];if(!candidate(seed))return null;put(seed);
 while(uncovered){
  const unknown=Array.from({length:size},(_,i)=>i).filter(i=>!known[i]);
  // Pick a tight frontier cell from a few randomized candidates.
  const shortlist=shuffled(unknown).slice(0,Math.min(4,unknown.length));let options=null;
  for(const i of shortlist){const opts=[];for(const p of byCell[i]){const stat=candidate(p);if(stat)opts.push([p,stat]);}if(!opts.length)return null;if(options===null||opts.length<options.length)options=opts;}
  let best=null,bestScore=-Infinity;
  for(const [p,[added,newFixed,newMines]] of options){
   const projected=(fixedCount+newFixed)/(size-uncovered+added);
   const target=goal/size;
   const score=added*.9-newFixed*1.2-Math.max(0,projected-target)*8+Math.min(newMines,3)*.12+Math.random()*5;
   if(score>bestScore){bestScore=score;best=p;}
  }
  if(!best)return null;put(best);
 }
 if(fixedCount<minFixed||fixedCount>maxFixed||mineCount<1||fixedCount+mineCount>=size)return null;
 const visible=new Map();for(let i=0;i<size;i++)if(clues[i]>=0){if(known[i]!==1||clues[i]!==near[i].filter(v=>known[v]===2).length)return null;visible.set(i,clues[i]);}
 const proof=tenMineDeduce(near,visible);if(!proof||proof.some((v,i)=>v!==known[i]))return null;
 return {cells:Array.from(known,(v,i)=>v===2?9:clues[i]>=0?20+clues[i]:near[i].filter(j=>known[j]===2).length),used};
}

// Prevalidated assemblies for bounded generation latency; never relax the rules.
const tenMineAssemblyBackup = {
 "5x5": [
  [9,9,2,21,21,21,23,9,9,9,21,9,9,24,9,21,23,9,9,9,9,9,2,21,21],
  [21,9,9,23,9,22,9,9,9,23,9,9,23,23,9,21,22,9,9,23,0,1,9,23,9],
  [0,0,21,9,22,20,21,0,23,9,22,9,2,9,9,9,3,21,9,23,22,9,21,2,9],
  [9,22,22,9,9,22,9,9,9,22,1,9,23,2,20,22,9,9,9,22,9,22,22,9,9],
  [21,21,9,23,9,9,22,22,9,9,23,9,2,9,22,9,23,0,21,20,22,9,21,0,0],
  [21,21,9,23,9,9,3,9,9,9,22,9,23,9,22,22,9,2,9,22,9,22,20,22,9],
  [9,9,23,9,21,22,9,9,9,22,20,21,21,23,9,0,0,2,9,9,0,21,9,22,21],
  [1,9,22,9,22,22,9,2,22,9,9,24,9,1,22,9,9,22,2,9,21,21,21,9,22],
  [1,21,9,21,21,9,1,1,21,9,22,20,0,2,9,9,1,22,9,22,9,22,9,9,21],
  [21,21,9,21,1,9,21,1,2,9,22,21,22,9,22,9,9,9,9,22,9,22,1,22,9],
  [9,22,1,22,9,9,9,9,9,22,22,9,24,9,22,1,22,9,9,9,9,22,9,22,21],
  [9,1,0,20,20,21,21,1,0,1,22,9,9,23,9,9,9,24,9,22,21,22,9,9,21],
  [21,22,9,22,21,9,9,24,9,9,22,2,9,23,9,9,22,1,0,1,22,9,1,20,20],
  [9,9,22,22,9,23,9,9,9,22,9,22,23,9,1,21,22,9,9,22,21,9,23,9,9],
  [22,9,22,9,9,9,22,1,9,23,22,1,0,22,9,9,9,22,21,9,21,22,9,21,21],
  [9,22,9,23,9,9,1,22,9,9,22,20,1,9,23,9,21,1,22,9,21,21,9,21,1]
 ],
 "6x7": [
  [21,0,22,9,2,20,9,2,9,24,9,1,1,21,3,9,9,22,22,9,9,24,9,9,9,24,9,9,9,23,9,9,22,3,9,9,21,21,1,9,22,21],
  [21,9,22,1,22,9,22,9,9,9,9,22,9,24,9,23,9,22,9,9,3,20,2,9,22,23,9,2,22,9,9,9,24,9,9,9,1,22,9,9,22,21],
  [9,9,22,1,22,9,22,23,9,9,9,22,9,9,22,22,9,22,2,21,20,2,9,9,9,21,1,9,24,9,2,20,20,22,9,22,9,21,0,21,9,21],
  [20,1,22,9,23,9,2,9,9,24,9,9,9,23,9,9,9,22,1,21,9,24,9,1,21,20,3,9,3,21,9,23,9,24,9,9,22,9,23,9,9,22],
  [21,9,9,9,22,9,21,9,24,9,21,1,0,2,9,3,20,0,0,20,3,9,2,21,21,21,9,24,9,9,9,23,9,9,22,21,22,9,23,9,1,0],
  [21,9,9,22,20,0,21,9,24,9,21,0,2,9,9,3,20,1,9,24,9,9,23,9,9,9,24,9,9,2,22,23,9,24,9,21,9,9,23,9,9,21],
  [22,9,9,23,9,22,9,22,3,9,23,9,22,2,9,3,20,21,9,9,23,9,1,1,22,9,2,9,23,9,21,21,21,9,9,22,9,1,20,22,9,21],
  [21,9,23,9,21,21,22,9,9,23,22,9,9,24,9,9,9,23,22,9,23,9,24,9,1,9,23,9,9,22,0,22,9,24,9,22,20,0,22,9,23,9],
  [22,9,1,21,9,22,9,2,20,20,23,9,21,0,1,1,9,22,0,1,9,2,21,0,0,20,23,9,2,21,21,21,9,24,9,9,9,22,9,9,9,22],
  [9,21,0,21,9,22,1,20,20,21,3,9,0,20,2,9,9,22,21,21,9,24,9,1,9,1,22,9,2,21,21,20,0,21,2,9,0,0,0,21,9,22],
  [1,9,22,9,9,21,20,2,22,9,9,22,2,9,9,24,9,9,9,24,9,9,23,9,9,9,24,9,22,1,22,23,9,24,9,21,9,9,23,9,9,21],
  [21,22,9,1,1,9,9,9,23,21,21,21,22,9,9,9,9,22,22,9,9,24,9,9,9,24,9,9,24,9,9,9,22,2,9,9,21,21,0,21,9,22],
  [21,9,23,9,21,21,22,9,9,2,2,9,9,9,3,21,9,23,9,24,9,3,9,9,9,9,24,9,24,9,22,22,9,24,9,9,9,1,22,9,22,21],
  [20,0,0,21,9,22,0,21,0,0,2,9,22,9,22,21,20,1,9,24,9,9,2,20,23,9,9,24,9,2,9,9,23,9,23,9,22,9,21,21,21,9],
  [20,0,22,9,9,9,0,21,9,9,23,22,0,21,9,24,9,9,0,20,3,9,9,23,0,1,9,24,9,9,20,1,22,9,3,21,1,9,22,9,9,21],
  [9,23,9,9,9,21,9,9,9,23,9,22,21,21,1,20,2,9,0,20,21,0,22,9,0,22,9,23,9,22,21,9,24,9,9,22,21,9,9,22,22,9]
 ],
 "8x8": [
  [21,9,9,22,9,9,9,21,21,21,2,21,9,24,9,21,9,3,9,2,23,9,3,21,23,9,23,9,9,24,9,9,9,9,1,1,22,9,22,21,9,23,21,0,0,1,20,0,22,9,9,2,20,0,0,21,21,9,23,9,1,20,1,9],
  [21,9,9,22,20,1,9,21,21,9,24,9,21,1,9,22,2,9,9,23,20,2,9,9,9,23,9,9,23,9,24,9,1,1,9,24,9,24,9,9,20,21,23,9,24,9,23,22,2,9,9,23,9,24,9,9,9,23,9,22,9,9,22,1],
  [9,22,9,9,23,9,21,1,1,22,9,24,9,3,22,9,22,9,24,9,24,9,9,23,9,24,9,24,9,24,9,9,23,9,24,9,24,9,24,9,9,23,9,9,9,23,9,9,21,1,9,23,21,21,9,23,20,20,2,9,1,20,2,9],
  [21,22,9,22,1,21,9,22,9,9,23,9,9,2,2,9,23,9,21,2,23,9,21,21,9,9,3,9,9,23,21,0,9,23,9,24,9,9,9,22,1,22,9,9,23,9,24,9,21,9,24,9,21,2,9,9,21,9,9,22,0,0,21,21],
  [9,21,21,9,9,22,22,9,1,20,20,1,23,9,9,9,21,0,20,22,9,9,23,21,9,1,22,9,24,9,9,1,21,2,9,24,9,24,9,22,2,9,24,9,24,9,24,9,9,23,9,23,9,23,9,22,9,21,21,1,9,22,9,21],
  [1,20,2,9,21,22,9,22,9,23,9,3,21,9,23,9,23,9,9,9,2,1,20,21,9,9,22,22,9,2,20,1,21,21,0,20,3,9,3,9,0,0,0,2,9,24,9,22,0,0,21,9,24,9,22,1,20,0,20,2,9,9,22,9],
  [9,23,9,1,20,0,21,21,22,9,9,2,21,22,9,9,21,21,23,9,9,9,24,9,9,2,9,9,24,9,9,22,9,23,9,24,9,2,22,0,9,9,9,9,9,23,9,22,22,9,23,21,2,9,9,9,21,9,9,1,21,9,22,21],
  [22,9,21,1,9,22,9,1,9,2,20,1,9,22,2,20,9,2,20,1,23,9,9,2,23,9,23,9,9,9,24,9,9,24,9,9,24,9,9,22,22,9,22,23,9,24,9,1,0,1,21,9,24,9,23,21,20,0,20,2,9,23,9,9],
  [9,1,0,0,21,9,9,22,22,21,20,20,21,9,23,9,9,9,22,0,0,1,20,21,9,24,9,21,20,0,20,0,9,9,9,1,20,1,0,0,22,9,23,0,22,9,2,21,22,9,9,22,9,24,9,9,9,9,22,0,22,9,9,22],
  [22,9,9,21,0,1,9,21,9,23,9,21,20,22,9,22,21,20,1,0,2,9,24,9,0,20,1,1,9,24,9,23,21,22,9,22,2,9,23,9,9,9,24,9,1,2,20,1,9,24,9,23,21,9,22,21,22,9,23,9,21,2,9,9],
  [9,22,21,9,9,9,23,9,23,9,21,2,23,9,9,2,9,9,23,9,9,3,21,21,23,9,9,9,24,9,3,9,9,22,2,9,9,24,9,23,22,20,20,23,9,9,23,9,9,1,22,9,3,21,20,21,9,22,9,23,9,1,0,0],
  [21,9,9,22,1,21,9,22,21,9,24,9,9,22,2,9,2,9,9,23,23,9,1,21,9,24,9,9,9,22,1,0,9,9,22,1,1,1,9,22,22,9,1,0,20,21,23,9,0,21,20,20,2,9,9,23,20,20,0,1,9,23,9,9],
  [21,9,1,0,21,9,21,0,21,1,20,20,0,1,20,0,9,22,20,0,0,1,20,1,23,9,21,1,21,9,23,9,9,9,3,9,1,2,9,9,1,22,9,23,21,21,9,23,20,0,22,9,9,23,9,9,0,20,1,9,23,9,22,21],
  [1,20,2,9,9,21,20,0,9,23,9,24,9,22,20,20,23,9,24,9,24,9,22,21,9,3,9,24,9,24,9,9,21,21,3,9,24,9,22,21,22,9,9,24,9,2,20,0,9,2,23,9,23,0,20,21,1,21,9,23,9,21,1,9],
  [20,21,22,9,23,9,9,21,1,9,9,9,9,23,9,22,20,23,9,24,9,21,2,9,2,9,9,9,2,20,1,21,9,22,23,9,1,2,9,2,1,21,9,9,23,9,24,9,1,21,9,24,9,23,9,22,9,22,9,9,9,22,9,1],
  [0,1,21,9,21,0,1,9,22,9,22,2,20,20,21,21,9,24,9,9,2,2,9,22,23,9,9,24,9,9,24,9,9,24,9,9,9,24,9,9,22,9,9,23,9,9,23,22,0,21,1,1,9,24,9,9,20,20,0,20,2,9,22,21]
 ],
 "8x9": [
  [21,9,9,23,9,2,9,21,22,9,9,9,2,21,21,21,9,9,23,21,2,9,3,9,21,3,9,2,9,24,9,23,1,9,9,23,9,9,24,9,0,22,9,9,9,3,9,23,20,22,9,9,23,20,23,9,21,9,24,9,9,23,9,23,21,9,9,22,2,9,23,9],
  [0,21,9,21,0,21,9,22,1,20,2,1,20,21,23,9,9,23,9,9,23,9,9,9,23,9,24,9,9,24,9,23,9,3,9,9,24,9,23,9,1,20,23,9,9,2,20,21,0,21,9,9,3,21,0,21,1,21,9,24,9,9,23,9,9,22,9,9,9,23,9,22],
  [22,9,9,23,9,22,21,20,9,9,24,9,3,9,9,2,21,3,9,2,21,9,24,9,1,9,23,0,20,2,9,9,22,9,9,1,0,0,21,22,9,2,1,21,0,0,2,9,9,22,2,9,1,21,9,23,23,9,9,23,20,20,23,9,9,22,22,9,1,21,9,22],
  [9,22,1,22,9,23,9,22,22,9,9,9,9,9,23,9,22,9,24,9,24,9,21,21,9,3,9,24,9,3,20,0,9,21,2,9,24,9,2,0,22,0,21,9,9,24,9,21,9,21,0,1,22,9,9,2,9,22,0,20,0,21,23,9,22,9,21,0,0,21,9,22],
  [0,20,21,9,21,1,9,22,20,20,22,9,2,0,22,9,21,22,9,24,9,1,0,22,9,9,24,9,2,21,21,9,9,24,9,3,22,9,23,9,23,9,24,9,9,23,9,9,9,23,9,9,3,21,9,23,1,1,9,24,9,23,9,9,20,0,22,9,23,9,23,9],
  [22,9,21,1,9,2,20,1,9,2,20,0,23,9,23,9,1,20,1,22,9,24,9,23,20,2,9,9,24,9,3,9,1,9,22,2,9,2,20,21,1,9,22,22,9,22,0,0,20,23,9,9,24,9,21,0,2,9,24,9,9,9,1,0,9,23,9,23,9,22,0,20],
  [9,22,9,9,2,20,21,0,1,22,9,24,9,23,9,21,22,9,24,9,24,9,23,20,9,24,9,9,9,24,9,2,23,9,9,24,9,9,24,9,9,24,9,9,23,9,9,22,22,9,22,1,20,3,9,1,0,1,20,0,21,9,23,21,20,0,0,0,20,22,9,9],
  [9,21,0,0,1,21,9,22,9,2,20,22,9,22,3,9,23,9,2,9,24,9,9,9,9,23,20,23,9,9,23,21,23,9,23,9,3,9,9,1,9,24,9,2,20,23,9,22,22,9,9,22,1,9,24,9,1,9,24,9,21,2,9,9,20,2,9,22,0,21,9,22],
  [9,2,9,9,23,9,21,0,22,21,22,9,9,23,20,0,9,9,23,9,24,9,21,21,9,24,9,24,9,2,22,9,9,9,9,9,22,22,9,23,23,9,24,9,3,9,23,9,9,23,9,23,9,9,23,9,21,20,21,22,9,24,9,9,0,0,1,9,23,9,22,21],
  [9,23,9,23,9,22,0,20,2,9,23,9,24,9,1,1,21,2,20,3,9,9,23,9,9,9,23,9,9,24,9,23,21,2,9,9,24,9,24,9,0,20,3,9,9,3,9,2,0,1,9,23,21,21,21,21,20,1,22,9,23,9,23,9,1,9,22,9,9,23,9,22],
  [9,23,9,1,0,0,21,0,23,9,2,20,20,22,9,22,9,23,1,20,22,9,24,9,23,9,9,23,9,24,9,22,9,9,24,9,24,9,9,22,9,24,9,24,9,2,23,9,9,9,24,9,23,21,9,23,22,22,9,24,9,21,23,9,9,1,22,9,22,21,9,22],
  [9,21,22,9,9,21,22,9,2,21,9,9,2,21,9,23,9,3,9,23,0,20,23,9,23,9,24,9,1,1,9,9,9,23,9,2,20,1,9,22,9,2,9,22,0,0,1,0,21,21,23,9,2,21,20,21,22,9,9,24,9,9,3,9,9,23,9,9,9,23,9,22],
  [1,20,2,9,1,21,9,22,9,23,9,23,0,20,23,9,23,9,9,9,1,1,9,23,9,9,24,9,22,0,22,9,21,3,9,24,9,22,2,9,1,9,24,9,24,9,9,22,1,22,9,24,9,24,9,1,9,22,23,9,24,9,9,22,22,9,9,23,9,22,22,9],
  [9,22,22,9,9,22,22,9,22,9,9,9,23,9,9,22,22,9,24,9,21,3,9,22,9,24,9,9,3,9,24,9,9,9,9,24,9,24,9,9,23,9,24,9,24,9,22,21,9,3,9,3,9,22,20,1,21,21,21,22,9,22,1,9,21,9,2,9,23,9,21,21],
  [21,9,23,9,9,23,9,22,22,9,9,23,9,9,23,9,9,24,9,2,9,23,20,21,9,9,2,20,3,9,21,1,23,9,1,1,9,9,23,9,9,23,20,0,23,9,9,9,23,9,21,1,9,9,22,22,9,23,20,0,23,9,2,9,22,9,21,1,9,2,20,1],
  [20,1,22,9,23,9,22,21,2,9,9,9,9,23,9,9,9,23,9,23,2,21,9,23,21,20,2,9,9,3,9,9,0,20,1,9,24,9,23,22,21,0,21,9,9,24,9,9,9,1,20,1,2,9,24,9,21,0,1,20,20,22,9,22,0,21,9,21,0,0,21,0]
 ],
 "9x9": [
  [1,20,0,0,0,21,9,21,0,9,1,1,20,20,1,9,2,21,22,22,9,22,1,0,22,9,9,9,9,24,9,9,22,0,1,21,9,24,9,9,24,9,22,20,0,9,9,24,9,9,24,9,22,1,22,22,9,24,9,9,24,9,9,9,1,22,9,9,9,9,9,22,1,20,1,9,22,22,9,9,21],
  [9,2,20,1,9,22,22,9,21,23,9,21,1,23,9,9,9,22,9,9,23,9,9,9,23,9,9,22,9,9,9,23,2,21,9,23,22,9,24,9,9,9,1,2,9,9,23,9,3,9,23,20,21,9,1,20,2,22,9,9,1,0,22,20,21,9,9,24,9,1,22,9,0,20,22,9,9,2,21,9,22],
  [9,2,21,9,21,0,21,9,1,22,9,2,1,20,20,22,9,22,22,9,9,2,20,1,9,24,9,9,9,24,9,22,2,9,9,9,9,24,9,24,9,9,24,9,23,22,9,9,9,24,9,9,23,9,1,9,24,9,9,9,3,21,21,21,23,9,23,9,24,9,9,2,9,9,9,22,9,9,9,23,9],
  [9,9,23,9,9,22,9,1,20,23,9,9,3,9,23,9,1,0,9,23,21,20,3,9,3,21,20,23,9,1,2,9,24,9,9,2,9,9,23,9,24,9,9,24,9,9,3,9,3,9,24,9,9,9,22,20,1,21,22,9,24,9,22,9,1,22,9,3,9,9,9,22,9,22,9,23,9,22,1,22,9],
  [21,22,9,9,22,9,9,9,21,9,9,24,9,23,9,24,9,22,9,23,9,24,9,24,9,9,9,1,20,2,9,9,9,9,24,9,1,20,22,9,24,9,23,9,22,9,2,9,9,9,22,2,9,1,22,21,9,24,9,2,9,23,21,9,22,22,9,2,20,3,9,9,22,9,1,1,20,1,9,22,21],
  [22,9,23,9,22,9,9,22,0,9,23,9,3,21,9,24,9,21,21,20,3,9,3,9,9,22,0,1,1,9,24,9,24,9,21,0,9,23,9,9,23,9,22,20,1,2,9,24,9,2,21,21,22,9,20,23,9,24,9,23,9,9,23,21,9,23,9,24,9,9,23,9,0,21,20,2,9,22,1,21,9],
  [20,20,1,9,22,9,1,20,0,0,21,0,21,21,9,22,20,20,22,9,22,1,22,9,9,22,21,9,24,9,9,9,9,24,9,9,23,9,9,24,9,24,9,3,21,9,9,24,9,23,9,24,9,2,2,9,9,2,20,22,9,24,9,20,23,9,22,0,0,2,9,9,1,9,23,9,21,0,21,9,22],
  [21,21,9,21,1,9,2,21,21,9,21,1,20,20,23,9,9,9,9,21,0,1,1,9,9,24,9,22,0,21,9,2,21,3,9,9,9,21,0,22,9,3,9,9,23,9,2,20,1,9,9,24,9,9,23,9,21,21,23,9,9,9,22,9,9,23,9,9,9,23,9,21,21,22,9,23,9,2,20,1,20],
  [21,9,1,0,21,9,23,9,9,22,9,22,1,20,3,9,23,22,9,24,9,9,3,9,24,9,9,9,9,9,24,9,24,9,23,9,22,21,3,9,24,9,22,20,2,9,2,9,24,9,3,20,1,9,2,20,22,9,24,9,2,21,21,9,21,1,22,9,24,9,9,22,21,21,9,21,2,9,9,23,9],
  [9,23,9,9,22,1,21,9,22,22,9,9,24,9,9,23,9,9,21,21,23,9,9,24,9,24,9,9,2,9,9,24,9,24,9,2,9,23,9,9,9,24,9,22,21,23,9,9,23,9,9,9,3,9,9,22,1,22,9,9,24,9,23,1,0,21,9,24,9,9,9,9,20,0,20,2,9,9,22,22,9],
  [20,21,9,23,9,22,1,21,9,20,0,23,9,24,9,9,23,9,21,2,9,24,9,24,9,9,22,9,9,24,9,9,9,24,9,22,21,22,9,9,24,9,9,24,9,0,20,3,9,9,9,24,9,9,21,2,9,24,9,24,9,22,22,9,9,24,9,23,9,22,1,9,22,9,9,9,22,9,1,20,1],
  [9,9,23,9,21,1,9,23,9,22,9,9,23,1,1,22,9,22,22,9,24,9,9,9,23,9,22,9,9,9,9,24,9,9,3,9,9,24,9,24,9,24,9,21,2,23,9,24,9,9,9,9,23,9,9,23,9,9,24,9,3,9,9,21,0,21,3,9,3,21,9,23,0,20,1,9,23,9,21,2,9],
  [9,21,0,21,9,9,9,23,9,1,20,20,2,9,24,9,9,22,20,0,1,9,24,9,3,21,21,0,20,0,22,9,24,9,3,9,0,20,0,21,22,9,24,9,23,0,20,2,9,2,23,9,24,9,0,21,9,24,9,9,24,9,22,0,21,9,9,9,24,9,22,0,20,0,22,9,23,9,22,0,20],
  [22,9,21,0,22,9,1,20,1,9,9,2,1,9,2,20,2,9,9,24,9,21,2,0,21,9,23,22,9,9,3,9,2,22,9,9,22,9,23,9,24,9,9,24,9,9,9,1,2,9,24,9,9,2,9,23,21,20,2,9,24,9,21,23,9,9,2,20,2,9,2,0,9,9,23,9,1,21,9,21,0],
  [1,9,23,9,21,21,0,21,0,20,23,9,9,23,9,23,9,1,21,9,24,9,9,24,9,23,20,0,2,9,9,24,9,9,9,2,0,22,9,24,9,9,23,9,9,22,9,24,9,24,9,2,9,23,9,24,9,9,9,3,20,23,9,9,9,22,22,9,9,23,9,23,21,21,20,1,9,23,9,23,9],
  [21,9,23,9,9,1,21,9,22,21,9,9,9,23,1,20,23,9,21,9,24,9,9,9,3,9,23,2,9,9,24,9,23,9,9,9,9,24,9,9,22,1,9,24,9,22,9,9,22,20,0,22,9,9,1,9,23,20,20,0,21,9,23,21,23,9,21,1,0,20,2,9,9,9,2,21,9,21,0,20,1]
 ],
 "9x10": [
  [21,9,9,2,21,9,21,1,9,22,9,24,9,22,21,0,20,21,9,24,9,24,9,2,0,20,0,9,9,9,9,24,9,1,20,21,23,9,24,9,9,9,22,22,9,9,23,9,24,9,24,9,9,23,21,1,22,9,24,9,24,9,9,1,9,23,9,9,24,9,24,9,20,23,9,3,22,9,24,9,22,1,9,23,9,21,2,9,9,21],
  [9,1,21,9,23,9,22,22,9,21,20,0,23,9,24,9,9,22,0,20,22,9,24,9,24,9,1,21,2,9,24,9,24,9,9,22,9,9,24,9,24,9,22,3,9,21,3,9,9,9,3,21,9,23,2,9,2,22,9,9,1,22,9,9,23,20,2,9,23,20,0,22,9,9,3,9,23,9,21,22,9,21,22,9,9,22,9,2,9,22],
  [21,22,9,2,21,2,9,9,21,9,9,24,9,9,9,24,9,21,22,23,9,9,24,9,9,3,21,9,9,24,9,9,9,24,9,9,9,24,9,2,21,3,9,22,21,9,9,2,0,2,9,3,20,21,23,9,21,21,9,23,9,2,9,9,23,20,20,1,20,1,0,21,23,9,2,20,20,20,1,20,0,9,23,9,21,0,21,9,21,0],
  [9,22,9,9,2,21,9,21,21,1,22,9,24,9,2,1,21,9,22,9,24,9,24,9,1,1,9,9,24,9,9,9,2,20,21,22,9,9,9,24,9,22,2,9,9,22,23,9,9,3,9,9,24,9,9,9,24,9,22,3,9,9,22,9,24,9,24,9,9,23,2,20,9,9,23,9,24,9,9,9,22,22,9,21,2,9,9,22,22,9],
  [9,23,9,23,9,9,9,22,9,23,9,23,9,9,24,9,21,1,9,2,21,9,24,9,3,20,0,1,0,20,2,9,24,9,2,21,21,0,1,0,22,9,24,9,9,9,23,9,22,0,2,9,2,21,23,9,24,9,1,21,1,0,1,9,24,9,2,1,9,2,22,9,9,9,2,20,20,23,9,9,23,21,21,0,0,1,9,22,22,9],
  [0,20,21,9,9,9,21,20,0,20,20,22,9,24,9,22,20,20,21,22,9,24,9,24,9,22,21,9,9,24,9,23,9,24,9,9,21,2,9,9,22,3,9,3,21,0,1,9,24,9,9,24,9,2,0,20,2,9,9,24,9,23,9,21,20,1,21,2,9,22,20,1,9,23,9,21,1,1,20,20,1,22,9,2,21,9,21,0,21,9],
  [22,9,21,0,22,9,9,22,9,9,9,22,2,9,24,9,22,1,9,24,9,9,24,9,24,9,22,2,9,9,23,9,23,9,24,9,21,21,2,20,1,0,22,9,9,9,3,9,2,0,20,1,9,23,23,9,24,9,1,20,20,23,9,9,3,9,22,0,0,1,9,22,9,21,2,0,20,0,1,21,21,21,21,9,21,0,21,9,2,9],
  [9,1,22,9,9,21,1,9,22,22,22,9,24,9,22,20,22,9,9,9,24,9,24,9,22,22,9,21,2,9,23,9,24,9,9,2,1,20,1,21,3,9,24,9,21,9,2,22,9,9,24,9,9,2,23,9,9,2,22,9,9,24,9,9,23,2,20,2,9,23,9,9,2,9,9,3,9,3,20,21,22,20,1,22,9,23,9,1,1,9],
  [20,0,20,2,9,9,22,9,22,0,0,21,9,24,9,2,22,9,21,0,21,2,9,24,9,2,21,9,23,9,23,9,9,24,9,2,23,9,24,9,24,9,9,24,9,9,9,9,24,9,9,24,9,22,9,24,9,9,9,24,9,22,0,9,9,23,21,2,9,9,2,21,22,23,9,22,21,9,24,9,9,9,9,23,9,22,9,9,9,22],
  [9,22,22,9,9,23,9,22,9,22,9,9,3,22,9,22,1,9,1,9,24,9,2,1,0,20,22,22,9,9,24,9,21,1,22,9,9,9,3,9,9,23,9,9,23,9,22,21,3,9,9,9,23,9,9,23,9,9,24,9,9,2,9,2,9,9,24,9,9,23,21,21,21,9,24,9,9,24,9,9,22,21,9,9,22,22,9,9,23,9],
  [21,9,9,23,9,9,2,21,21,21,3,9,9,2,22,9,9,9,9,9,23,21,20,2,9,24,9,23,9,9,1,2,9,24,9,22,9,3,9,23,9,24,9,9,22,2,20,2,9,9,9,9,24,9,9,21,2,9,24,9,23,9,22,21,21,9,24,9,9,21,21,1,0,20,3,9,9,23,0,1,9,0,21,9,23,9,9,21,0,21],
  [20,0,1,9,2,21,0,20,0,0,20,20,23,9,9,22,20,20,20,21,1,9,9,24,9,22,21,2,9,2,21,2,9,3,9,9,9,24,9,2,0,21,21,1,21,23,9,24,9,1,1,9,2,21,9,24,9,3,20,20,23,9,9,22,9,24,9,2,1,9,9,23,0,22,9,24,9,23,9,23,9,20,0,22,9,23,9,2,20,1],
  [9,1,22,9,2,20,1,9,21,22,22,9,24,9,2,20,21,21,9,9,24,9,24,9,1,1,9,9,24,9,24,9,9,22,1,21,23,9,24,9,9,24,9,9,2,9,23,9,24,9,9,9,23,9,9,2,9,9,22,22,9,23,9,21,21,23,9,22,1,22,9,22,22,9,9,24,9,9,2,9,22,9,23,9,9,9,22,0,22,9],
  [21,9,2,20,0,21,9,23,9,22,9,9,22,20,0,2,9,23,9,9,24,9,1,20,21,23,9,21,23,9,9,22,2,9,9,23,1,9,9,24,9,9,24,9,9,22,9,24,9,9,24,9,2,1,9,24,9,9,24,9,23,20,20,9,9,22,2,9,9,9,1,0,23,9,21,22,9,24,9,21,0,9,22,21,9,23,9,22,0,20],
  [21,9,23,9,9,23,9,22,9,22,9,9,9,23,9,9,22,1,9,23,21,1,21,9,24,9,22,22,9,1,1,20,2,9,24,9,22,9,23,9,1,22,9,9,23,9,23,9,9,2,9,2,22,9,9,2,9,23,20,1,21,0,1,21,21,23,9,1,22,9,2,21,22,9,9,3,21,9,24,9,9,9,23,9,9,22,9,9,9,22],
  [22,9,22,9,1,0,0,21,0,9,22,20,2,20,20,22,9,22,2,20,22,9,2,22,9,24,9,9,23,9,24,9,9,24,9,2,23,9,24,9,9,24,9,3,21,9,24,9,24,9,9,24,9,9,2,9,24,9,24,9,9,22,21,21,22,9,24,9,22,1,20,0,9,2,22,9,9,2,20,0,21,22,9,21,1,22,9,1,21,9]
 ],
 "10x10": [
  [21,21,21,1,9,22,1,21,9,22,9,9,9,22,2,9,9,2,2,9,9,9,24,9,23,9,24,9,22,21,22,9,9,24,9,3,9,24,9,2,22,9,24,9,23,21,3,9,24,9,9,3,9,24,9,9,9,24,9,22,2,21,3,9,9,24,9,9,9,22,9,9,9,24,9,9,24,9,24,9,22,23,9,9,23,22,9,24,9,9,9,9,9,23,9,21,2,9,22,21],
  [22,9,21,0,22,9,9,21,22,9,9,2,21,1,9,23,2,21,9,23,21,2,9,1,2,9,9,23,9,9,2,9,23,20,20,1,22,9,24,9,9,24,9,1,0,20,2,9,9,22,23,9,23,20,21,2,9,24,9,22,9,24,9,23,9,9,24,9,24,9,22,9,24,9,24,9,9,24,9,22,0,22,9,24,9,9,24,9,22,1,20,0,22,9,23,9,9,9,22,9],
  [22,9,23,9,9,22,22,9,23,9,9,23,9,24,9,9,9,3,9,23,21,0,22,9,9,9,23,20,23,9,0,20,1,9,23,9,9,3,9,23,21,20,2,9,22,1,2,9,24,9,9,2,9,24,9,1,21,2,9,9,1,20,2,9,22,2,9,1,1,21,21,20,1,1,1,9,23,20,20,0,9,23,9,21,20,2,9,1,20,21,22,9,2,20,0,21,9,21,1,9],
  [9,2,20,1,9,22,20,21,9,22,23,9,21,1,23,9,1,21,23,9,9,9,23,9,9,9,23,9,9,9,9,24,9,24,9,24,9,24,9,22,23,9,24,9,24,9,24,9,9,22,9,23,9,9,9,3,9,9,23,9,21,1,9,23,21,21,3,9,23,9,0,22,9,9,23,9,9,24,9,9,1,9,23,9,9,2,23,9,9,22,20,1,20,1,1,21,9,23,9,21],
  [21,9,23,9,9,21,1,9,2,20,21,9,9,24,9,22,20,22,9,1,21,9,24,9,24,9,22,22,9,22,0,2,9,24,9,24,9,9,24,9,0,20,3,9,24,9,2,23,9,23,21,1,9,24,9,3,22,9,24,9,9,21,2,9,24,9,9,24,9,2,2,20,0,23,9,9,24,9,3,21,9,2,21,9,24,9,9,24,9,9,22,9,21,2,9,22,22,9,9,22],
  [1,9,22,9,9,22,22,9,23,9,22,9,23,9,24,9,9,3,9,23,9,24,9,9,9,9,23,20,23,9,22,9,9,23,9,9,9,23,9,23,22,9,3,21,9,24,9,9,24,9,9,24,9,22,3,9,24,9,9,2,22,9,24,9,9,24,9,22,1,20,1,9,9,24,9,9,22,0,20,1,21,23,9,9,3,21,0,20,22,9,9,9,9,23,9,21,0,1,9,22],
  [9,23,9,9,23,9,21,2,9,22,2,9,9,24,9,23,2,9,24,9,20,21,23,9,24,9,9,24,9,9,1,21,9,24,9,3,22,9,9,22,9,23,9,9,24,9,3,9,9,22,9,9,23,9,9,24,9,24,9,9,23,9,21,1,22,9,24,9,24,9,9,23,21,20,0,22,9,24,9,23,23,9,9,2,20,2,9,9,23,9,9,9,23,9,2,9,23,9,21,21],
  [21,22,9,9,22,22,9,9,9,21,9,9,23,9,9,9,9,24,9,22,23,9,21,1,23,9,24,9,24,9,9,9,2,1,9,24,9,24,9,9,9,23,9,21,22,9,24,9,22,21,1,20,1,1,2,9,9,3,20,0,0,20,2,9,9,24,9,9,22,1,0,22,9,24,9,9,9,24,9,9,1,9,23,9,2,21,3,9,22,22,20,21,20,21,0,1,9,22,1,9],
  [22,9,21,0,21,9,1,21,9,22,9,9,22,20,22,9,2,21,23,9,9,24,9,3,9,24,9,9,9,22,22,9,23,9,24,9,9,24,9,22,2,9,3,9,9,9,24,9,24,9,9,24,9,23,9,3,9,9,9,22,22,9,2,20,1,21,9,23,9,1,1,9,2,20,1,1,1,20,1,21,21,23,9,23,9,9,22,20,2,9,9,9,23,9,23,9,9,2,9,22],
  [0,1,21,9,21,0,0,21,9,22,22,9,22,2,20,20,0,21,23,9,9,24,9,9,21,20,2,9,9,9,22,9,22,2,20,22,9,24,9,22,2,9,3,9,23,9,24,9,9,22,9,24,9,9,9,9,9,9,24,9,2,9,9,24,9,24,9,24,9,2,21,21,22,9,24,9,24,9,22,21,9,2,20,22,9,24,9,22,2,9,22,9,21,0,22,9,2,21,9,22],
  [9,9,23,9,9,9,23,9,9,9,23,9,9,9,23,22,9,9,23,22,9,22,21,23,9,21,2,2,9,9,9,22,1,9,9,3,9,21,21,1,23,9,23,9,24,9,22,0,0,0,9,9,9,9,9,9,2,20,0,21,9,24,9,24,9,24,9,1,21,9,9,9,24,9,24,9,22,0,0,21,22,22,9,24,9,22,1,20,20,1,9,1,22,9,2,21,9,21,21,9],
  [1,9,22,9,9,23,9,21,1,9,22,9,23,9,24,9,22,0,20,21,9,24,9,24,9,23,21,0,20,21,9,9,24,9,24,9,9,22,1,9,22,23,9,23,9,9,24,9,22,21,9,9,3,21,9,24,9,24,9,2,22,9,9,2,2,9,24,9,24,9,21,9,24,9,21,22,9,9,9,2,22,9,9,3,21,21,9,24,9,21,9,22,22,9,9,22,9,9,9,21],
  [22,9,9,2,21,9,23,9,9,22,9,9,24,9,22,23,9,24,9,9,21,3,9,24,9,9,24,9,3,21,2,9,24,9,24,9,9,24,9,2,9,24,9,24,9,3,22,9,24,9,22,9,24,9,24,9,21,3,9,9,0,22,9,24,9,3,22,9,23,22,21,20,22,9,24,9,9,23,9,9,9,22,0,22,9,23,2,21,9,23,22,9,21,0,22,9,9,21,22,9],
  [9,22,9,2,9,22,22,9,1,0,9,23,9,21,3,9,9,2,20,21,2,9,2,2,9,24,9,1,21,9,21,2,21,9,24,9,3,20,20,21,9,9,23,9,9,24,9,22,20,0,21,2,9,9,24,9,24,9,22,21,0,20,3,9,9,24,9,24,9,9,0,1,9,24,9,9,24,9,24,9,20,0,23,9,23,9,9,24,9,9,20,1,9,9,21,1,22,9,22,21],
  [22,9,23,9,23,9,23,9,9,9,9,23,9,24,9,23,9,9,23,21,21,20,2,9,2,0,2,9,9,1,21,20,0,2,20,20,21,23,9,22,9,1,22,9,2,2,9,9,24,9,21,22,9,24,9,9,24,9,9,2,2,9,24,9,9,24,9,24,9,21,9,24,9,23,3,9,24,9,2,1,22,9,24,9,9,24,9,2,22,9,21,9,9,22,2,9,9,22,9,22],
  [20,0,22,9,23,9,1,0,21,9,0,22,9,24,9,9,22,20,21,22,22,9,24,9,9,24,9,3,9,9,9,24,9,24,9,9,24,9,24,9,23,9,24,9,9,24,9,23,9,22,9,9,9,24,9,9,23,1,21,20,9,23,22,9,24,9,9,9,2,1,22,9,21,3,9,9,9,23,9,9,22,9,2,9,9,23,2,21,9,23,9,22,0,22,9,9,9,21,22,9]
 ]
};
function tenMine(s=0){
 const [w,h]=tenDims(s,'mine_field'),size=w*h;
 for(let attempt=0;attempt<40;attempt++){
  const assembled=tenMineAssemble(w,h);
  if(assembled)return fourPuzzle('mine_field',s,size,[w,h,...assembled.cells]);
 }
 const backups=tenMineAssemblyBackup[`${w}x${h}`];
 const source=backups[fourRand(0,backups.length-1)],flipX=fourRand(0,1),flipY=fourRand(0,1),swap=w===h&&fourRand(0,1)===1;
 const cells=Array.from({length:size},(_,i)=>{let x=i%w,y=Math.floor(i/w);if(swap)[x,y]=[y,x];if(flipX)x=w-1-x;if(flipY)y=h-1-y;return source[y*w+x];});
 const near=Array.from({length:size},(_,i)=>tenMineNeighbors(i,w,h)),visible=new Map();cells.forEach((v,i)=>{if(v>=20)visible.set(i,v-20);});
 const proof=tenMineDeduce(near,visible);
 if(!proof||proof.some((v,i)=>v!==(cells[i]===9?2:1)))throw new Error('Geçersiz mayın şablonu yedeği');
 return fourPuzzle('mine_field',s,size,[w,h,...cells]);
}
function tenMineStatus(p,g){if(!Array.isArray(g)||g.length!==p.target||g.some(v=>v!==null&&v!==1&&v!==2))return null;const cells=p.numbers.slice(3);let wrong=0,left=0;for(let i=0;i<cells.length;i++){if(cells[i]===9&&g[i]===1)wrong++;if(cells[i]<9&&g[i]!==1)left++;if(cells[i]>=10&&g[i]!==null)return null;}if(wrong>3)return null;return {terminal:wrong===3||left===0,won:left===0&&wrong<3};}
function tenStars(s=0){const k=[12,14,16,18,20,22,25][tenBand(s)];let path;
 for(let a=0;a<100;a++){let x=fourRand(1,7),y=fourRand(1,7);path=[[x,y]];const edges=[];while(path.length<k){const moves=[];for(const [dx,dy] of [[1,0],[-1,0],[0,1],[0,-1]])for(let step=1;step<=3;step++){const u=x+dx*step,v=y+dy*step;if(u<0||u>8||v<0||v>8||path.some(p=>p[0]===u&&p[1]===v))continue;moves.push([u,v]);}let chosen=null;for(const next of shuffled(moves)){const nextPath=[...path,next],nextEdges=[...edges,[path.length-1,path.length]];if(tenPlanar(nextPath,nextEdges)){chosen=next;edges.push(nextEdges[nextEdges.length-1]);break;}}if(!chosen)break;[x,y]=chosen;path.push(chosen);}if(path.length===k)break;}
 if(path.length!==k){path=Array.from({length:k},(_,i)=>[Math.floor(i/9)%2===0?i%9:8-i%9,Math.floor(i/9)]);}
 const pts=[path[0],...shuffled(path.slice(1,-1)),path[k-1]];return fourPuzzle('star_constellation',s,k,pts.flat());}
function tenStarValid(p,g){const k=p.target,pts=Array.from({length:k},(_,i)=>p.numbers.slice(1+2*i,3+2*i));if(g.length!==k||g[0]!==0||g[k-1]!==k-1||new Set(g).size!==k||g.some(v=>!Number.isInteger(v)||v<0||v>=k))return false;for(let i=1;i<k;i++){const a=pts[g[i-1]],b=pts[g[i]];if(a[0]!==b[0]&&a[1]!==b[1])return false;if(pts.some((v,j)=>j!==g[i-1]&&j!==g[i]&&tenOn(a,b,v)))return false;}return tenPlanar(pts,g.slice(1).map((v,i)=>[g[i],v]));}
function tenClock(s=0){const k=s===0?3:[2,3,4,5,6,7,8][tenBand(s)];const ops=Array.from({length:k-1},()=>fourRand(0,1));if(ops.length>1&&new Set(ops).size===1)ops[fourRand(0,ops.length-1)]=1-ops[0];return fourPuzzle('clock_math',s,1,[k,...Array.from({length:k},(_,i)=>[i===0?1:ops[i-1],fourRand(0,719)]).flat()]);}
function tenRectValid(p,g){const n=p.numbers,w=n[1],h=n[2],used=new Set();if(g.length!==p.target)return false;for(let i=0;i<g.length;i++){const v=g[i],rot=v%2,x=Math.floor(v/2)%w,y=Math.floor(Math.floor(v/2)/w),a=n[3+i*2+rot],b=n[3+i*2+1-rot];if(v<0||x+a>w||y+b>h)return false;for(let r=y;r<y+b;r++)for(let c=x;c<x+a;c++){const id=r*w+c;if(used.has(id))return false;used.add(id);}}return used.size===w*h;}
function tenValidate(p,a){const g=a?.grid,n=p.numbers,k=p.target;if(p.gameKey==='mine_field')return tenMineStatus(p,g)?.terminal===true;if(!Array.isArray(g)||g.length!==k||!g.every(Number.isSafeInteger))return false;switch(p.gameKey){
 case 'train_load':{const r=n[1],c=n[2],pool=n.slice(3+r);return new Set(g).size===k&&g.every(v=>v>=0&&v<pool.length)&&n.slice(3,3+r).every((t,i)=>g.slice(i*c,(i+1)*c).reduce((a,v)=>a+pool[v],0)===t);}
 case 'gear_balance':return g.every((v,i)=>v>0&&v*n[4+i]===n[2]*n[3]);
 case 'pipe_flow':{const count=n[1];return g.every((v,i)=>{const a=n[2+2*count+4*i],b=n[4+2*count+4*i];return v===n[3+2*a]/n[2+2*a]+n[3+2*b]/n[2+2*b];});}
 case 'circuit_resistance':return g[0]===Array.from({length:n[1]},(_,i)=>n[3+2*i]/n[2+2*i]).reduce((a,b)=>a+b,0);
 case 'rectangle_fit':return tenRectValid(p,g);
 case 'team_ranking':{const w=n[2],scores=Array.from({length:k},(_,i)=>n.slice(3+i*w,3+(i+1)*w).reduce((a,b)=>a+b,0));return new Set(g).size===k&&g.every((v,i)=>v>=0&&v<k&&(!i||scores[g[i-1]]>scores[v]));}
 case 'knot_solver':{const count=n[1];return g.every(v=>v>=0&&v<=1000)&&tenPlanar(Array.from({length:count},(_,i)=>g.slice(i*2,i*2+2)),Array.from({length:(n.length-2-2*count)/2},(_,i)=>n.slice(2+2*count+2*i,4+2*count+2*i)));}
 case 'star_constellation':return tenStarValid(p,g);
 case 'clock_math':return g[0]===((Array.from({length:n[1]},(_,i)=>(n[2+i*2]===1?1:-1)*n[3+i*2]).reduce((a,b)=>a+b,0)%720)+720)%720;
 default:return false;
}}

// Yedi yeni oyun: soru verisi, cevap kuralları ve aşama ayarları.
const sevenGemTemplates={"7":[[[3,3,3,3,3,3,3,3,5,5,5,4,4,4,2,5,6,5,4,4,4,2,6,6,4,4,4,4,2,2,2,2,2,1,1,0,0,0,0,0,0,1,0,0,0,0,0,0,1],[1,10,19,23,32,35,48]],[[2,2,2,2,1,1,1,2,0,0,0,0,0,1,2,2,2,2,3,0,1,3,3,3,3,3,0,1,3,4,4,5,5,6,6,3,4,4,6,6,6,6,3,3,3,6,6,6,6],[0,10,20,23,32,36,47]],[[2,2,2,2,2,2,3,1,4,4,4,4,4,3,1,4,4,4,6,4,3,1,5,5,4,6,4,3,0,5,5,5,6,3,3,0,0,0,5,6,3,3,0,0,0,5,5,3,3],[5,9,18,21,31,41,43]],[[2,2,2,2,2,2,2,2,6,6,6,2,2,3,2,6,6,6,4,4,3,2,0,0,6,5,4,4,1,0,0,0,0,4,4,1,0,0,4,4,4,4,1,0,0,4,4,4,4],[3,8,20,25,28,37,47]],[[1,1,1,1,2,2,3,1,1,6,6,6,5,3,0,0,6,6,6,5,3,0,6,6,6,6,5,3,0,6,6,6,6,4,3,0,0,4,4,4,4,3,0,0,4,4,3,3,3],[4,8,19,23,28,38,48]],[[6,6,6,6,0,0,0,6,6,6,6,3,3,0,6,6,5,3,3,3,0,4,4,5,3,3,3,1,4,4,3,3,3,2,1,4,4,1,2,2,2,1,4,4,1,1,1,1,1],[0,11,20,23,33,36,45]],[[0,0,0,2,2,2,2,1,0,0,2,2,2,2,1,1,1,1,6,6,2,1,1,1,1,5,5,2,1,1,1,1,5,5,3,4,5,5,5,5,5,3,4,4,4,4,4,4,3],[0,10,19,23,34,39,43]],[[1,1,1,1,2,2,6,1,1,1,2,2,2,6,1,1,1,2,2,2,6,1,1,1,2,3,3,6,1,1,0,0,0,3,6,5,5,5,5,4,3,6,5,5,6,6,6,6,6],[1,13,17,26,30,39,42]],[[5,5,5,0,0,0,0,4,5,5,0,0,0,0,4,5,5,2,1,0,0,4,6,6,2,1,0,1,4,2,2,2,1,1,1,4,2,2,2,2,2,3,3,3,3,3,3,3,3],[6,9,18,22,31,35,47]],[[1,1,1,6,6,6,6,1,1,1,6,6,6,6,2,1,0,3,4,5,6,3,0,0,3,4,5,5,3,0,0,3,4,5,5,3,3,3,3,4,5,5,3,3,3,3,5,5,5],[6,9,14,25,29,38,47]],[[5,5,5,5,6,6,6,5,6,6,6,6,6,6,5,5,4,1,1,1,0,4,4,4,2,0,0,0,4,4,4,2,0,0,0,4,3,3,2,0,0,0,3,3,3,2,0,0,0],[6,7,18,22,31,40,44]],[[5,5,5,6,6,6,6,5,5,5,6,6,6,6,5,5,5,1,1,0,0,4,4,5,1,0,0,0,4,4,5,1,0,2,2,4,4,4,1,1,1,2,4,4,3,3,3,3,3],[4,7,19,22,31,41,44]],[[2,1,1,1,0,0,0,2,1,1,0,0,0,0,2,2,4,5,0,0,0,2,2,4,5,0,0,0,2,3,4,5,5,0,0,2,3,6,5,5,6,6,2,2,6,6,6,6,6],[3,12,14,23,32,36,48]],[[0,0,2,2,6,6,6,0,0,2,3,6,6,6,0,0,2,3,6,6,6,0,0,2,3,6,6,6,0,2,2,4,4,6,6,0,1,4,4,4,6,5,0,0,5,5,5,5,5],[0,10,20,23,32,36,47]],[[5,4,4,4,4,0,0,5,5,6,6,4,0,0,5,5,6,6,4,3,0,6,6,6,3,3,3,0,6,2,2,2,3,3,0,6,2,0,0,3,3,0,6,1,1,0,0,0,0],[6,8,18,21,31,40,44]],[[5,5,5,5,5,5,5,5,4,4,5,5,6,6,5,5,4,4,4,6,6,3,3,4,4,4,1,0,2,1,1,1,1,1,0,2,1,1,1,1,0,0,2,1,1,1,1,0,0],[4,9,19,22,34,38,42]],[[2,2,2,2,2,2,3,2,2,2,4,4,4,4,2,2,2,4,4,5,5,0,0,1,4,4,5,5,0,1,1,6,6,5,5,1,1,1,6,6,5,5,1,1,1,6,6,5,5],[6,10,15,26,28,39,44]],[[1,1,1,1,1,2,2,1,1,1,1,1,2,3,6,6,6,1,2,2,3,6,0,1,1,3,3,3,6,0,0,3,3,4,5,6,5,5,4,4,4,5,5,5,5,5,5,5,5],[6,10,14,26,30,39,43]],[[6,5,4,4,4,3,3,6,6,4,4,4,3,3,6,6,4,4,3,3,3,6,6,4,4,2,3,3,2,2,2,2,2,1,1,2,2,2,2,2,2,1,2,2,0,0,1,1,1],[1,11,14,26,31,41,44]],[[0,0,1,4,4,4,4,0,0,1,5,5,6,4,1,1,1,6,6,6,4,2,1,1,6,4,4,4,2,2,2,4,4,4,4,3,2,2,4,4,4,4,3,3,3,3,3,3,3],[0,10,19,23,34,36,46]],[[2,2,2,2,2,2,2,2,2,3,3,3,3,2,4,4,4,4,4,4,2,5,5,4,4,4,4,1,5,5,6,6,6,6,1,5,6,6,6,6,6,0,0,0,0,0,0,0,0],[3,12,16,27,29,39,42]],[[2,2,2,2,2,1,1,2,2,3,3,3,3,1,4,3,3,3,3,3,1,4,3,3,1,1,1,1,4,5,5,1,5,6,6,5,5,5,0,5,6,6,5,5,5,5,5,6,6],[4,9,20,21,33,38,43]],[[1,1,1,1,1,1,1,1,1,1,1,1,2,0,4,4,4,3,2,2,0,4,4,4,3,3,0,0,5,5,5,3,3,0,0,5,5,5,5,5,0,0,5,5,6,6,5,0,0],[2,12,14,25,34,36,45]],[[1,1,2,2,2,4,4,1,1,2,2,3,3,4,1,1,1,1,4,4,4,0,4,4,4,4,4,4,0,4,4,4,4,4,4,0,6,4,4,5,5,5,0,6,6,6,6,6,6],[2,11,15,27,28,40,45]],[[3,3,3,3,3,0,0,3,3,3,3,3,0,1,4,3,3,3,2,2,1,4,1,1,2,2,2,1,4,1,1,1,1,1,1,4,6,6,6,6,5,5,4,4,5,5,5,5,5],[1,12,14,24,34,39,44]],[[1,1,1,1,1,0,0,1,1,1,2,2,0,0,6,6,6,2,2,2,2,6,6,6,2,2,2,2,5,5,6,4,3,2,2,5,5,5,5,3,2,2,5,5,5,5,3,2,2],[2,12,15,27,31,35,46]],[[4,4,5,6,6,6,6,4,4,4,4,4,6,6,2,2,2,3,4,6,6,2,1,1,3,3,6,6,0,0,1,3,3,6,6,0,0,1,1,1,1,1,0,0,1,1,1,1,1],[2,13,18,21,31,36,47]],[[6,6,6,5,5,4,4,6,5,5,5,5,4,4,6,6,5,5,5,4,4,6,6,3,3,4,4,4,2,2,3,4,4,0,0,2,2,2,1,1,0,0,2,1,1,1,0,0,0],[1,13,18,23,28,40,45]],[[0,1,2,2,2,2,2,0,1,1,1,1,2,2,0,0,0,0,0,2,2,0,0,4,4,3,3,2,5,5,4,6,6,2,2,5,5,4,6,6,6,6,5,5,5,6,6,6,6],[6,10,15,26,28,37,46]],[[4,4,4,3,3,2,2,4,4,4,4,4,2,2,4,4,4,4,4,2,2,4,4,4,0,1,1,1,4,5,0,0,0,6,6,5,5,0,0,0,6,6,5,5,5,5,5,5,6],[3,12,15,25,30,35,48]],[[3,3,3,3,3,0,0,3,2,2,3,3,0,0,2,2,2,4,5,1,0,2,2,2,5,5,1,0,2,2,5,5,6,1,0,2,2,5,6,6,1,1,2,2,2,1,1,1,1],[1,13,17,26,30,39,42]],[[5,5,6,6,6,6,6,5,5,5,6,6,6,6,5,5,4,4,4,6,6,1,1,1,2,3,3,2,1,2,2,2,2,2,2,1,2,2,2,2,0,0,1,1,1,0,0,0,0],[4,8,17,26,30,41,42]]],"10":[[[8,8,9,9,9,9,9,9,9,9,8,5,5,4,4,4,9,9,9,9,8,5,6,6,4,4,3,3,9,9,8,5,6,6,4,3,3,3,3,3,8,5,6,6,6,6,6,2,2,3,8,5,6,5,6,6,6,2,2,2,8,5,5,5,6,6,6,2,2,2,8,7,7,6,6,0,0,2,2,2,8,7,7,0,0,0,0,1,1,1,8,8,7,0,0,0,1,1,1,1],[0,5,13,18,21,26,34,39,42,47,50,55,63,68,71,76,84,89,92,97]],[[4,4,4,4,4,8,8,8,8,8,4,5,5,5,5,8,8,8,8,8,4,5,7,7,7,8,9,9,8,8,4,6,7,7,7,0,0,9,9,9,4,6,7,7,7,0,0,0,9,9,4,6,6,6,6,6,0,0,1,1,4,6,6,6,6,6,0,0,0,1,4,3,3,2,2,2,2,1,1,1,4,4,3,3,2,2,1,1,1,1,4,4,3,3,2,2,1,1,1,1],[0,5,13,18,21,26,34,39,42,47,50,55,63,68,71,76,84,89,92,97]],[[0,0,0,0,0,0,3,3,3,3,0,0,0,1,1,0,2,3,3,3,0,0,0,1,0,0,2,3,3,3,8,8,0,1,2,2,2,4,4,4,8,8,8,8,2,2,2,4,4,4,8,9,9,8,2,2,2,4,5,5,8,9,9,7,7,6,6,4,4,5,8,9,9,7,7,7,6,5,5,5,8,9,9,7,8,6,6,5,5,5,8,8,8,8,8,6,6,5,5,5],[2,7,14,19,21,26,33,38,40,45,52,57,64,69,71,76,83,88,90,95]],[[2,2,2,2,5,5,5,9,9,9,2,1,1,1,5,5,5,9,9,9,2,1,1,5,5,5,6,6,9,9,2,2,0,5,5,4,6,6,9,9,2,2,0,0,4,4,6,6,9,9,2,0,0,0,4,4,4,6,9,9,2,0,0,0,4,4,4,7,8,8,2,3,3,4,4,7,7,7,8,8,3,3,3,4,4,7,7,7,8,8,3,3,3,4,4,7,7,7,7,7],[0,5,13,18,21,26,34,39,42,47,50,55,63,68,71,76,84,89,92,97]],[[3,3,3,3,3,3,3,1,1,0,4,4,4,3,3,3,3,1,1,0,4,4,4,4,3,3,1,1,1,0,4,4,4,4,3,2,1,1,2,0,5,6,6,6,6,2,2,2,2,0,5,5,6,6,6,0,0,0,0,0,5,5,6,6,6,6,6,6,7,7,5,5,8,8,8,8,8,8,7,7,9,9,9,9,8,8,8,8,7,8,9,9,9,9,8,8,8,8,8,8],[2,7,14,19,21,26,33,38,40,45,52,57,64,69,71,76,83,88,90,95]],[[4,4,4,4,3,3,3,2,2,2,4,4,0,0,0,3,3,2,2,2,5,4,0,0,0,3,3,2,2,2,5,0,0,0,0,1,3,2,2,1,5,5,5,5,5,1,2,2,2,1,6,6,5,5,5,1,1,1,1,1,7,6,5,5,5,9,9,9,9,9,7,6,5,7,7,7,8,8,9,9,7,5,5,7,7,7,8,8,9,9,7,7,7,7,7,7,8,8,9,9],[0,5,13,18,21,26,34,39,42,47,50,55,63,68,71,76,84,89,92,97]],[[7,7,7,6,6,6,6,2,2,2,7,6,7,6,6,6,6,2,3,2,7,6,6,6,6,6,3,3,3,2,7,7,7,5,6,6,3,3,3,1,7,7,7,5,5,4,4,3,3,1,8,8,8,8,5,4,4,4,1,1,8,8,8,8,5,4,4,4,1,1,8,8,8,8,0,0,0,0,1,1,9,8,9,9,0,0,0,1,1,1,9,9,9,9,0,0,0,1,1,1],[2,7,14,19,21,26,33,38,40,45,52,57,64,69,71,76,83,88,90,95]],[[4,4,4,3,3,3,3,2,2,2,4,9,9,9,9,3,3,2,2,2,4,9,9,9,9,3,2,2,2,1,4,4,9,9,9,2,2,1,1,1,4,4,9,8,8,0,0,0,1,1,4,4,9,8,8,0,0,0,1,1,5,4,6,6,8,8,7,0,0,0,5,5,5,6,6,6,7,7,7,0,6,6,6,6,6,6,7,7,7,0,6,6,6,6,6,7,7,0,0,0],[3,8,10,15,22,27,34,39,41,46,53,58,60,65,72,77,84,89,91,96]],[[0,0,8,8,8,8,9,9,6,6,0,0,8,8,8,9,9,9,6,6,1,0,8,8,8,8,6,6,6,6,1,0,8,8,8,8,7,7,7,6,1,0,8,8,7,7,7,7,7,6,1,1,1,1,2,2,2,5,6,6,1,1,1,2,2,2,3,5,6,6,1,1,1,2,2,2,3,5,5,5,3,3,3,3,3,3,3,4,4,5,3,4,4,4,4,4,4,4,4,4],[2,7,10,15,23,28,31,36,44,49,52,57,60,65,73,78,81,86,94,99]],[[6,6,6,6,6,6,5,5,5,5,6,7,7,7,8,6,5,5,5,5,6,7,8,8,8,6,6,8,8,5,6,7,8,8,8,8,8,8,8,5,2,2,9,9,9,9,9,9,9,5,2,2,1,1,1,0,0,5,5,5,2,2,1,1,1,0,0,4,5,5,2,2,1,1,1,0,0,4,4,4,2,2,2,0,0,0,0,3,3,4,2,2,2,3,3,3,3,3,3,4],[0,5,12,17,24,29,31,36,43,48,50,55,62,67,74,79,81,86,93,98]],[[5,5,5,5,5,6,6,9,9,9,5,5,5,5,5,5,6,9,9,9,4,4,4,5,7,6,6,9,9,9,4,4,4,5,7,7,7,8,9,9,4,4,4,5,4,7,7,8,8,8,3,3,4,4,4,7,7,8,8,8,3,3,2,2,2,2,7,7,8,8,3,3,3,2,2,1,1,1,1,1,0,0,0,2,2,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0],[0,5,13,18,21,26,34,39,42,47,50,55,63,68,71,76,84,89,92,97]],[[6,6,6,6,6,6,6,6,6,6,6,7,7,8,6,6,9,5,5,5,6,7,8,8,9,9,9,5,5,5,7,7,8,8,9,9,9,4,4,5,0,0,0,8,8,8,9,4,4,4,0,0,0,8,8,3,3,4,4,4,0,0,0,8,8,3,4,4,4,4,0,0,8,8,8,3,3,3,3,3,1,1,8,8,8,1,2,2,2,3,1,1,1,1,1,1,2,2,2,3],[0,5,12,17,24,29,31,36,43,48,50,55,62,67,74,79,81,86,93,98]],[[8,7,7,7,7,7,6,6,6,6,8,9,9,9,7,7,6,6,6,5,8,9,9,9,6,6,6,4,4,5,8,8,9,9,6,6,6,4,4,5,8,8,9,9,6,6,6,4,4,5,8,8,9,2,2,3,3,4,4,5,8,8,2,2,3,3,0,0,4,5,8,8,2,2,2,1,1,0,0,0,2,2,2,2,2,1,1,1,1,0,1,1,1,1,1,1,1,1,0,0],[1,6,14,19,22,27,30,35,43,48,51,56,64,69,72,77,80,85,93,98]],[[4,4,4,4,4,5,5,5,6,6,4,4,4,4,4,8,8,5,5,6,3,3,4,4,4,8,8,7,7,6,3,3,2,2,8,8,8,7,7,6,3,3,2,2,8,8,9,9,7,6,3,2,2,2,2,2,9,9,7,6,3,2,1,1,2,2,9,7,7,6,1,1,1,1,0,9,9,7,7,6,1,1,1,1,0,7,7,7,7,6,1,0,0,0,0,7,7,7,7,7],[0,5,13,18,21,26,34,39,42,47,50,55,63,68,71,76,84,89,92,97]],[[2,2,2,1,1,1,1,0,0,0,2,2,2,1,1,5,5,0,0,0,2,2,2,1,1,4,5,0,0,0,3,3,2,2,4,4,5,5,5,0,3,3,2,2,4,4,5,5,5,0,3,3,2,4,4,4,6,6,6,0,4,3,2,4,4,4,6,7,7,7,4,4,4,4,9,9,9,7,7,7,9,9,9,9,9,9,9,7,7,7,8,8,8,8,8,8,7,7,7,7],[3,8,11,16,24,29,32,37,40,45,53,58,61,66,74,79,82,87,90,95]],[[7,6,6,6,6,6,6,6,6,6,7,7,7,5,5,5,5,5,5,6,8,8,7,5,4,5,5,5,5,6,8,9,9,9,4,5,5,5,6,6,8,9,4,4,4,3,2,2,2,2,8,9,4,3,3,3,2,2,2,2,8,9,3,3,3,3,2,2,2,2,8,9,3,3,0,0,0,1,1,1,8,9,8,8,8,0,0,0,1,1,8,8,8,8,8,0,0,0,1,1],[0,5,12,17,24,29,31,36,43,48,50,55,62,67,74,79,81,86,93,98]],[[0,0,0,0,5,5,5,5,7,7,0,0,0,0,5,5,5,5,6,7,1,1,1,5,5,6,6,6,6,7,1,1,1,4,6,6,6,6,6,7,1,1,4,4,6,6,6,6,6,7,1,1,4,4,6,6,8,8,8,8,1,2,2,4,4,4,8,9,9,9,2,2,2,4,4,4,9,9,9,9,2,2,3,3,3,4,9,9,9,9,2,2,3,3,3,3,9,9,9,9],[3,8,11,16,24,29,32,37,40,45,53,58,61,66,74,79,82,87,90,95]],[[1,1,0,0,0,0,3,3,4,5,1,1,1,0,0,0,3,4,4,5,1,1,1,0,0,3,3,4,4,5,1,3,3,3,3,3,6,6,5,5,1,3,3,3,3,6,6,6,5,5,1,2,3,8,8,6,6,5,5,5,2,2,2,8,8,8,6,6,6,6,2,2,2,8,9,8,8,6,6,6,9,8,8,8,9,8,8,6,6,7,9,9,9,9,9,7,7,7,7,7],[3,8,10,15,22,27,34,39,41,46,53,58,60,65,72,77,84,89,91,96]],[[7,7,7,7,7,7,9,9,9,9,6,6,8,8,7,7,9,9,9,9,6,6,8,8,8,8,8,9,9,9,6,6,6,5,5,9,9,9,9,9,6,6,5,5,5,9,1,1,1,1,6,6,4,1,1,1,1,0,0,1,4,4,4,2,3,3,3,3,0,1,4,4,4,2,3,3,3,3,0,0,4,4,4,2,2,2,2,3,0,0,4,4,4,3,3,3,3,3,0,0],[0,5,13,18,21,26,34,39,42,47,50,55,63,68,71,76,84,89,92,97]],[[2,2,2,2,2,1,7,7,7,7,2,2,2,2,2,1,8,8,8,7,3,3,2,1,1,1,9,9,8,7,3,3,3,1,9,9,9,9,8,6,3,3,3,1,9,9,9,9,8,6,3,3,3,1,9,9,0,9,8,6,3,4,4,0,0,0,0,6,6,6,5,5,4,0,0,0,0,6,6,6,5,4,4,5,5,5,5,6,6,6,5,5,5,5,5,5,5,6,6,6],[3,8,11,16,24,29,32,37,40,45,53,58,61,66,74,79,82,87,90,95]],[[6,6,6,6,6,6,4,4,4,3,6,6,6,6,6,6,4,4,3,3,6,6,6,5,5,5,5,4,3,3,7,7,7,5,5,5,5,4,4,2,8,8,7,8,8,4,4,4,4,2,8,8,8,8,8,1,1,4,4,2,8,0,0,1,1,1,1,4,4,2,8,0,1,1,1,1,1,1,2,2,8,0,0,0,0,0,0,0,9,9,8,9,9,9,9,9,9,9,9,9],[4,9,11,16,23,28,30,35,42,47,54,59,61,66,73,78,80,85,92,97]],[[3,3,3,3,3,3,9,9,9,9,3,3,3,4,3,3,5,5,9,9,3,3,3,4,4,4,4,5,9,9,3,2,2,4,4,5,5,5,9,9,2,2,2,2,5,5,5,5,9,8,2,2,2,2,5,7,7,7,7,8,1,0,0,0,5,7,7,7,8,8,1,0,0,0,5,6,6,7,7,7,1,0,0,1,1,1,6,6,7,7,1,1,1,1,1,1,6,6,7,7],[1,6,13,18,20,25,32,37,44,49,51,56,63,68,70,75,82,87,94,99]],[[5,5,5,5,8,8,8,8,8,8,4,4,5,5,7,7,6,6,8,8,4,4,5,6,6,7,7,6,9,9,4,5,5,6,6,6,6,6,9,9,4,5,6,6,0,0,1,1,9,9,4,5,6,6,0,0,1,1,9,9,3,5,5,5,0,1,1,1,9,9,3,5,5,2,2,2,2,1,1,1,3,3,3,2,2,3,1,1,1,1,3,3,3,3,3,3,1,1,1,1],[2,7,14,19,21,26,33,38,40,45,52,57,64,69,71,76,83,88,90,95]],[[4,4,4,4,3,3,3,3,2,2,5,5,5,4,3,3,3,2,2,2,5,5,5,4,4,3,3,2,2,2,5,5,5,4,4,1,1,1,2,2,5,5,5,4,4,1,1,1,1,1,5,7,7,4,4,0,0,0,0,0,5,7,7,7,8,8,8,8,0,0,5,7,7,7,9,9,9,8,8,9,6,7,7,7,9,9,9,9,9,9,6,6,6,6,9,9,9,9,9,9],[1,6,14,19,22,27,30,35,43,48,51,56,64,69,72,77,80,85,93,98]],[[6,6,6,6,6,6,6,6,6,6,6,6,6,8,8,8,7,7,7,6,5,5,6,8,9,8,7,7,6,6,5,5,9,9,9,8,8,7,3,3,5,5,9,9,9,9,3,3,3,3,5,5,5,9,9,9,4,3,3,3,5,5,5,4,4,4,4,3,3,2,0,0,5,5,1,1,1,3,3,2,0,0,0,1,1,1,2,2,2,2,0,0,0,1,1,1,2,2,2,2],[1,6,13,18,20,25,32,37,44,49,51,56,63,68,70,75,82,87,94,99]],[[6,6,6,6,6,5,1,1,1,1,6,6,6,5,5,5,1,1,1,1,7,6,6,5,0,0,1,2,1,1,7,7,7,5,0,0,1,2,2,2,9,9,7,5,0,0,0,2,2,2,9,9,7,5,5,0,0,3,3,2,9,9,7,8,5,0,0,3,3,3,9,9,9,8,5,4,4,3,3,3,9,9,9,8,5,5,4,3,3,3,9,8,8,8,5,5,4,3,3,3],[4,9,12,17,20,25,33,38,41,46,54,59,62,67,70,75,83,88,91,96]],[[2,2,2,2,1,1,1,1,1,0,2,3,1,1,1,0,0,0,0,0,3,3,1,1,1,0,0,0,9,9,3,5,5,5,5,0,0,0,9,9,3,5,5,4,6,9,9,9,9,8,3,4,4,4,6,9,9,8,8,8,3,4,4,6,6,6,6,8,8,8,3,3,4,6,6,6,6,8,8,7,3,3,3,3,6,6,6,7,7,7,3,3,3,3,6,6,7,7,7,7],[3,8,10,15,22,27,34,39,41,46,53,58,60,65,72,77,84,89,91,96]],[[4,4,3,3,2,2,2,2,2,2,4,3,3,3,2,2,1,1,2,2,4,5,5,3,2,2,1,1,1,1,4,5,5,5,5,5,5,1,1,1,4,5,5,5,5,5,6,6,0,1,4,5,5,5,7,7,7,6,0,0,4,4,4,4,7,6,7,6,0,0,4,4,8,8,8,6,6,6,0,0,8,8,8,9,9,9,6,6,6,0,8,9,9,9,9,9,6,6,6,0],[4,9,11,16,23,28,30,35,42,47,54,59,61,66,73,78,80,85,92,97]],[[0,0,1,1,5,6,6,6,6,6,0,1,1,1,5,7,7,7,6,6,0,1,1,1,5,7,7,7,7,7,0,1,1,1,5,5,5,5,5,7,0,1,2,2,5,5,4,5,5,7,0,0,0,2,4,4,4,5,5,7,3,3,2,2,4,4,9,9,9,7,3,4,4,4,4,4,9,9,9,7,3,3,3,3,3,3,9,9,9,8,3,3,3,3,3,3,9,8,8,8],[0,5,13,18,21,26,34,39,42,47,50,55,63,68,71,76,84,89,92,97]],[[6,6,6,6,3,3,2,2,2,2,6,6,6,6,3,2,2,2,2,2,6,5,5,5,3,2,2,1,1,1,6,5,5,5,3,3,3,3,3,1,6,5,4,4,3,3,4,4,3,1,6,4,4,4,4,4,4,4,3,0,7,4,4,4,4,9,9,0,0,0,7,7,7,8,9,9,9,0,0,0,7,7,8,8,9,9,9,9,9,0,7,7,8,8,8,9,9,9,9,0],[2,7,10,15,23,28,31,36,44,49,52,57,60,65,73,78,81,86,94,99]],[[4,4,4,4,4,4,3,3,3,3,4,4,4,4,4,2,2,3,3,3,5,0,0,4,4,2,9,9,9,9,5,0,0,4,4,2,9,9,9,9,5,0,0,0,2,2,9,9,9,9,5,0,0,0,2,8,8,9,9,9,5,1,1,1,2,8,8,8,8,9,5,1,1,1,1,1,6,7,8,9,6,6,6,1,1,1,6,7,8,8,6,6,6,6,6,6,6,7,7,7],[1,6,13,18,20,25,32,37,44,49,51,56,63,68,70,75,82,87,94,99]],[[5,5,4,4,4,4,4,4,4,3,5,9,9,9,0,0,2,2,2,3,5,9,9,9,0,0,2,2,2,3,5,9,9,9,0,1,2,2,2,3,5,9,9,9,1,1,1,1,2,3,5,9,9,8,1,1,1,1,2,3,5,8,8,8,1,1,7,7,2,3,6,8,8,7,1,1,7,7,2,3,6,6,6,7,7,7,7,7,2,3,6,6,6,6,6,6,6,6,2,2],[3,8,10,15,22,27,34,39,41,46,53,58,60,65,72,77,84,89,91,96]]],"12":[[[11,11,10,10,10,10,10,10,9,9,9,9,11,10,10,10,10,8,8,8,9,9,9,9,11,11,11,0,0,8,8,8,8,8,8,8,11,11,11,0,8,8,8,8,8,8,8,8,11,11,0,0,8,7,7,7,7,7,7,7,11,11,1,1,1,7,7,6,6,6,6,7,11,11,1,1,1,7,7,6,6,6,6,6,11,11,1,1,1,5,5,5,5,5,5,5,2,1,1,1,1,5,5,5,5,5,5,5,2,2,3,3,3,4,4,4,5,5,5,5,2,2,2,2,3,4,4,4,4,3,3,3,2,2,2,2,3,3,3,3,3,3,3,3],[6,11,13,20,27,34,36,41,50,55,64,69,78,83,85,92,99,106,108,113,122,127,136,141]],[[7,7,8,8,8,8,9,9,9,9,9,9,7,7,7,8,8,8,9,9,9,10,9,9,7,7,7,8,8,8,9,10,10,10,0,0,7,7,7,8,8,9,9,10,0,0,0,0,6,6,6,6,8,8,8,11,0,0,0,0,6,6,6,6,8,8,8,11,0,0,0,0,6,6,5,5,5,11,11,11,0,0,1,1,4,4,5,5,5,11,11,11,11,11,1,1,4,3,3,3,3,11,11,11,11,11,1,1,4,3,3,3,3,2,2,2,2,2,1,1,4,3,3,3,3,2,2,2,2,2,2,2,4,4,3,3,3,3,3,3,3,3,3,3],[4,11,14,21,24,31,41,46,51,56,61,66,76,83,86,93,96,103,113,118,123,128,133,138]],[[3,3,3,3,3,3,3,3,4,4,4,4,3,3,3,3,3,5,5,3,4,4,4,4,3,3,2,2,2,5,5,4,4,4,6,6,3,3,2,2,2,5,5,4,6,6,6,6,3,2,2,2,2,5,5,5,6,6,6,6,0,0,1,1,1,1,1,6,6,6,6,6,0,0,0,1,1,1,1,1,7,6,8,8,0,0,0,10,10,1,1,1,7,8,8,8,10,10,10,10,10,10,11,11,7,7,8,8,10,10,10,10,9,11,11,11,7,7,8,8,10,10,10,10,9,11,11,11,11,11,11,8,10,10,10,10,9,9,9,8,8,8,8,8],[3,10,13,20,30,35,40,45,50,55,60,65,75,82,85,92,102,107,112,117,122,127,132,137]],[[6,6,6,6,7,7,7,7,7,7,7,7,5,6,6,6,6,8,8,8,8,7,7,7,5,5,5,5,4,8,9,9,7,7,7,7,5,5,5,4,4,9,9,9,0,0,0,0,5,5,5,4,4,9,9,0,0,0,0,0,4,4,4,4,4,4,9,9,9,0,1,1,4,4,4,4,4,4,10,9,9,0,1,1,3,3,3,10,10,10,10,9,9,0,1,1,3,3,3,10,11,11,11,11,11,0,1,1,3,3,3,3,2,11,11,11,11,0,1,2,3,3,3,3,2,11,11,11,11,0,0,2,3,3,3,3,2,2,2,2,2,2,2,2],[1,6,15,20,29,34,36,43,50,57,64,71,73,78,87,92,101,106,108,115,122,129,136,143]],[[2,3,3,3,4,4,4,4,4,4,7,7,2,3,3,3,4,4,4,4,4,4,7,7,2,3,3,5,5,4,4,4,6,6,6,7,2,3,3,5,5,5,5,5,6,6,6,7,2,2,2,5,5,6,6,6,6,6,6,7,2,2,2,5,5,6,6,6,8,8,8,7,2,1,1,5,5,6,6,6,8,8,8,7,1,1,1,10,10,10,10,10,8,8,8,8,1,1,0,10,10,10,10,9,8,8,8,8,1,1,0,0,0,10,10,9,9,9,8,8,1,1,1,1,0,10,10,10,9,9,11,11,1,1,1,1,0,0,0,11,11,11,11,11],[3,10,12,17,26,31,40,45,54,59,61,68,75,82,84,89,98,103,112,117,126,131,133,140]],[[3,3,3,3,2,2,2,2,0,0,0,0,3,3,3,2,2,2,2,2,0,0,0,0,3,3,3,5,5,2,2,2,0,0,1,0,3,3,3,5,5,5,5,1,0,0,1,0,3,4,4,4,4,4,5,1,1,1,1,0,11,11,4,4,4,4,5,5,1,1,0,0,11,11,4,4,10,10,10,6,1,1,8,8,11,11,4,4,10,10,10,6,6,6,8,8,11,11,10,10,10,10,10,6,6,7,7,8,10,10,10,10,10,10,10,7,7,7,7,8,10,10,10,9,8,8,8,7,7,7,7,8,10,9,9,9,8,8,8,8,8,8,8,8],[2,9,16,23,24,31,41,46,51,56,61,66,76,83,86,93,96,103,113,118,123,128,133,138]],[[1,1,1,1,2,2,2,2,3,3,3,3,0,1,1,1,2,2,2,2,2,11,11,3,0,1,1,2,2,2,2,2,2,11,11,3,0,1,1,2,11,11,11,11,11,11,11,3,0,1,2,2,11,7,7,11,11,11,11,3,0,0,0,11,11,7,7,6,6,11,3,3,9,9,0,10,10,7,7,7,6,11,4,4,9,9,9,9,10,7,7,7,6,6,4,4,9,9,9,9,10,7,8,6,6,6,4,4,9,9,9,9,10,8,8,6,6,5,5,4,8,9,9,8,8,8,8,6,6,5,5,4,8,8,8,8,8,8,8,6,5,5,5,4],[3,10,12,17,26,31,40,45,54,59,61,68,75,82,84,89,98,103,112,117,126,131,133,140]],[[6,6,6,7,7,7,7,7,10,10,10,10,6,7,7,7,7,8,7,7,10,10,10,10,6,7,7,7,7,8,8,8,10,10,11,11,6,7,7,7,4,4,9,8,10,10,11,11,6,7,7,7,4,4,9,9,9,11,11,11,6,6,4,4,4,4,4,9,9,11,11,11,5,6,5,5,4,4,4,1,1,11,11,11,5,5,5,5,4,2,2,1,1,1,11,11,3,3,3,4,4,2,2,2,0,1,11,11,3,3,3,4,4,2,2,2,0,1,1,1,3,3,3,4,4,2,0,0,0,1,1,1,3,3,2,2,2,2,0,0,0,1,1,1],[3,10,12,17,26,31,40,45,54,59,61,68,75,82,84,89,98,103,112,117,126,131,133,140]],[[7,8,8,8,1,1,1,1,0,0,0,0,7,8,8,8,1,1,1,1,1,2,2,0,7,8,8,8,1,1,1,1,2,2,2,0,7,7,7,8,9,9,2,1,2,3,3,0,7,7,7,8,9,9,2,2,2,3,0,0,7,11,11,9,9,9,9,2,2,3,4,4,7,10,11,11,11,11,9,9,3,3,4,4,7,10,11,11,10,10,10,9,3,4,4,4,7,10,10,10,10,9,10,9,9,4,4,4,7,6,6,6,6,9,9,9,9,4,4,4,7,6,6,6,6,5,5,9,9,4,4,4,7,6,6,6,6,6,5,5,5,5,4,4],[4,9,18,23,25,32,39,46,48,53,62,67,76,81,90,95,97,104,111,118,120,125,134,139]],[[7,7,7,7,7,6,6,6,6,5,5,5,7,8,8,8,7,6,9,9,9,5,5,5,7,8,8,8,7,6,9,9,9,5,5,5,7,8,8,9,9,9,9,9,9,5,5,5,7,8,8,11,11,11,11,11,9,9,9,5,8,8,8,11,11,11,11,9,9,9,9,5,0,0,0,1,1,11,11,9,4,4,4,5,0,1,0,1,1,11,11,9,4,4,3,3,0,1,1,1,1,10,11,9,9,4,3,3,0,0,1,1,1,10,10,10,10,4,3,3,0,0,1,1,2,2,2,10,10,4,4,3,0,0,1,1,2,2,2,2,2,3,3,3],[1,8,15,22,24,29,38,43,52,57,66,71,73,80,87,94,96,101,110,115,124,129,138,143]],[[10,10,10,11,2,2,2,2,2,3,3,4,10,10,10,11,2,1,1,1,1,3,3,4,10,11,11,11,2,1,1,1,1,3,3,4,10,10,2,2,2,1,1,1,1,3,3,4,10,10,2,2,2,1,0,0,1,4,4,4,10,10,2,2,2,1,0,0,0,4,4,4,10,10,2,2,1,1,0,0,0,4,4,4,9,9,9,2,2,7,6,6,0,4,5,5,9,9,9,8,8,7,6,6,0,5,5,5,9,9,9,8,8,7,6,6,5,5,5,5,8,9,9,8,8,7,7,6,5,5,5,5,8,8,8,8,8,8,7,6,6,5,5,5],[3,10,12,17,26,31,40,45,54,59,61,68,75,82,84,89,98,103,112,117,126,131,133,140]],[[6,6,5,5,5,4,4,4,4,4,3,3,6,6,5,5,5,5,0,0,0,4,3,3,6,6,5,5,5,5,0,0,0,4,3,3,6,6,1,1,1,0,0,0,0,3,3,3,7,6,1,1,1,0,0,2,2,3,3,3,7,8,8,1,1,0,0,2,2,3,3,3,7,7,8,1,1,1,2,2,11,11,11,11,7,7,8,1,1,9,9,9,11,11,11,10,7,7,8,9,9,9,9,9,11,11,11,10,7,7,8,9,9,9,9,9,11,11,11,10,8,8,8,9,9,9,8,9,11,11,11,10,8,8,8,8,8,8,8,9,10,10,10,10],[1,6,16,23,26,33,36,43,53,58,63,68,73,78,88,95,98,105,108,115,125,130,135,140]],[[0,0,0,6,6,6,6,6,6,6,6,6,0,0,0,6,5,5,7,7,7,7,7,6,1,0,0,6,6,5,7,7,7,7,7,6,1,1,2,2,2,5,7,7,7,6,6,6,1,1,2,2,2,5,7,8,8,8,8,9,1,2,2,2,4,5,7,8,9,9,9,9,1,1,2,2,4,4,7,7,9,9,9,9,1,1,2,3,3,4,7,7,9,9,10,10,1,1,3,3,3,4,11,11,9,9,10,10,1,1,3,4,4,4,11,11,9,9,10,10,3,3,3,4,4,4,4,11,9,10,10,10,3,3,3,3,3,3,4,11,11,11,11,11],[2,9,16,23,25,30,39,44,53,58,60,67,74,81,88,95,97,102,111,116,125,130,132,139]],[[11,11,11,11,11,7,7,7,7,7,7,7,11,11,10,7,7,7,5,5,5,5,5,7,10,10,10,7,0,0,5,5,5,6,6,6,10,7,7,7,0,0,5,5,5,6,6,6,10,7,7,0,0,0,5,4,4,4,4,4,10,7,7,0,0,0,5,4,4,4,4,4,10,7,1,1,0,0,5,5,4,4,4,4,10,8,1,1,1,1,5,5,3,4,2,2,10,8,8,1,1,1,1,1,3,3,2,2,10,10,8,9,9,1,1,1,3,3,2,2,10,10,8,9,9,9,9,2,3,3,3,2,10,10,10,10,9,9,9,2,2,2,2,2],[3,10,13,20,30,35,40,45,50,55,60,65,75,82,85,92,102,107,112,117,122,127,132,137]],[[2,2,2,2,3,3,11,11,11,11,11,11,2,2,2,3,3,3,3,10,10,11,11,11,2,2,2,3,3,3,3,10,10,10,11,11,2,2,1,3,3,3,3,10,10,10,11,11,1,1,1,4,4,3,3,9,9,9,9,9,1,1,1,4,4,3,3,3,8,8,8,9,1,1,5,5,4,4,4,4,8,8,8,8,1,1,5,5,5,5,4,4,8,8,7,7,0,0,0,6,6,5,6,6,8,8,7,7,0,0,0,6,6,6,6,6,8,8,8,7,0,0,0,0,6,6,6,6,8,8,8,7,0,0,0,0,6,6,6,6,6,7,7,7],[1,6,15,20,29,34,36,43,50,57,64,71,73,78,87,92,101,106,108,115,122,129,136,143]],[[2,2,2,2,2,2,2,2,2,2,2,2,2,1,1,7,7,7,7,3,3,3,3,3,1,1,1,7,7,7,7,4,4,4,3,3,1,1,1,7,7,7,7,4,4,4,3,3,0,0,0,8,7,7,7,4,4,4,4,5,0,0,0,8,7,6,6,5,5,5,5,5,0,0,8,8,7,7,6,5,5,5,5,5,0,0,8,9,9,9,6,5,5,5,11,11,0,0,9,9,9,9,6,6,11,11,11,11,9,9,9,9,9,10,10,10,11,11,11,11,9,9,9,9,9,10,10,10,11,11,11,11,9,9,9,9,10,10,10,10,10,11,11,11],[4,11,14,21,24,31,41,46,51,56,61,66,76,83,86,93,96,103,113,118,123,128,133,138]],[[4,4,4,4,4,4,4,4,4,3,3,3,4,4,5,5,5,5,5,2,2,3,3,3,5,5,5,5,5,5,5,2,2,2,3,3,5,5,5,5,5,5,5,2,2,2,3,3,7,7,5,5,6,6,6,2,2,2,2,1,8,7,5,5,6,6,0,0,0,1,1,1,8,7,7,7,6,6,0,0,0,1,1,1,8,7,7,0,0,0,0,0,1,1,10,10,8,0,0,0,9,9,9,9,10,10,10,11,8,0,8,8,9,9,9,9,10,9,11,11,8,0,8,8,9,9,9,9,9,9,11,11,8,8,8,11,11,11,11,11,11,11,11,11],[2,9,12,19,29,34,39,44,49,54,64,71,74,81,84,91,101,106,111,116,121,126,136,143]],[[9,9,9,10,11,11,11,11,11,11,11,11,9,9,9,10,1,1,0,11,11,11,11,11,9,9,10,10,1,1,0,11,11,11,11,11,9,9,9,1,1,1,0,4,4,4,4,4,8,9,9,2,0,0,0,4,4,5,5,5,8,9,9,2,0,0,0,0,4,5,5,5,8,8,8,2,0,0,0,0,4,5,5,5,8,8,8,2,0,0,2,2,3,5,5,5,8,7,7,2,2,2,2,2,3,5,5,6,8,7,7,7,7,7,3,3,3,3,3,6,8,7,7,7,7,7,3,3,3,3,3,6,8,8,7,7,7,7,7,6,6,6,6,6],[3,10,12,17,26,31,40,45,54,59,61,68,75,82,84,89,98,103,112,117,126,131,133,140]],[[5,5,5,5,5,5,5,5,5,4,4,4,5,6,4,4,4,5,5,5,5,4,4,4,6,6,4,4,4,4,4,4,4,4,3,3,6,6,6,1,1,4,4,2,2,2,3,3,6,6,6,0,1,4,4,2,3,2,3,3,7,7,6,0,1,1,1,1,3,3,3,3,7,7,7,0,1,1,10,10,10,10,3,3,7,7,7,0,1,1,10,10,10,10,10,10,7,9,9,0,0,0,0,11,11,10,10,10,8,9,9,9,9,9,11,11,11,11,11,10,8,8,8,9,9,9,11,11,11,11,11,10,8,8,8,9,9,9,9,9,9,9,9,9],[3,10,13,20,30,35,40,45,50,55,60,65,75,82,85,92,102,107,112,117,122,127,132,137]],[[10,10,10,10,10,11,11,11,11,11,11,11,10,10,1,1,1,1,1,0,11,11,11,11,10,10,1,1,1,1,1,0,11,5,5,5,10,9,9,2,2,1,1,0,11,5,5,5,10,10,9,2,2,1,0,0,11,11,5,5,8,9,9,2,2,1,0,0,4,5,5,5,8,9,9,2,1,1,2,3,4,5,5,5,8,9,9,2,1,1,2,3,4,4,4,5,8,7,7,2,2,2,2,3,3,3,3,5,8,7,7,7,7,7,3,3,3,3,3,5,8,7,8,7,7,7,3,3,3,3,3,6,8,8,8,7,7,6,6,6,6,6,6,6],[3,8,17,22,24,31,38,45,52,59,61,66,75,80,89,94,96,103,110,117,124,131,133,138]],[[4,4,4,4,4,4,4,4,4,4,4,5,4,4,10,10,10,10,10,5,5,5,5,5,4,4,10,10,9,9,10,5,5,5,5,5,4,3,3,2,2,9,10,10,11,11,11,5,4,4,3,2,2,9,9,9,11,11,11,6,1,1,3,3,2,9,9,9,6,6,6,6,1,1,3,3,2,9,9,9,6,6,6,6,1,1,1,2,2,8,8,9,6,6,6,6,0,0,1,2,2,8,8,8,7,6,6,6,0,0,1,1,2,8,7,7,7,6,6,6,0,0,1,1,1,8,7,7,7,7,7,7,0,0,1,1,1,8,8,7,7,7,7,7],[2,7,16,21,30,35,37,44,51,58,60,65,74,79,88,93,102,107,109,116,123,130,132,137]],[[11,11,11,11,11,10,10,10,10,10,9,9,10,10,11,11,11,10,4,4,5,9,9,9,10,10,11,11,11,10,4,4,5,9,8,8,10,11,11,11,11,10,10,4,5,9,8,8,10,10,10,10,10,10,10,4,5,5,5,8,1,0,10,10,0,3,3,3,5,5,5,8,1,0,0,0,0,3,3,3,5,6,6,8,1,0,0,0,0,2,2,3,5,5,6,8,1,0,0,0,0,2,3,3,6,6,6,8,1,1,0,0,2,2,7,7,7,6,6,8,1,1,2,2,2,7,7,7,7,7,7,8,1,1,1,2,2,7,7,7,7,7,8,8],[3,10,13,20,30,35,40,45,50,55,60,65,75,82,85,92,102,107,112,117,122,127,132,137]],[[0,0,0,0,0,5,5,5,5,5,5,5,0,0,0,0,0,4,4,5,5,5,5,5,0,0,1,1,1,4,4,5,5,5,5,5,1,1,1,1,1,4,4,4,4,5,5,6,1,1,1,2,3,3,3,3,4,5,5,6,1,1,2,2,2,2,3,3,3,6,6,6,11,11,2,2,2,2,3,3,3,6,7,7,11,11,2,2,9,9,9,9,9,9,9,7,11,10,10,10,9,9,9,9,9,9,9,7,11,11,11,10,9,9,8,8,8,8,9,7,11,11,11,10,10,7,8,8,8,7,7,7,11,11,11,10,10,7,7,7,7,7,7,7],[2,7,12,17,27,34,37,44,54,59,64,69,74,79,84,89,99,106,109,116,126,131,136,141]],[[2,2,2,2,2,3,3,3,3,3,4,4,2,2,2,2,2,1,1,3,3,3,4,4,2,1,1,1,1,1,1,3,3,4,4,4,2,2,8,8,1,1,1,1,1,4,4,4,9,9,8,8,1,1,8,8,0,0,0,4,9,9,9,8,8,8,8,8,0,0,0,4,11,11,9,9,8,8,8,8,0,0,0,5,11,11,9,9,8,8,8,7,7,6,6,5,11,11,9,9,10,6,6,6,7,7,6,5,11,11,11,10,10,6,6,6,6,6,6,5,11,11,11,10,10,6,6,6,6,6,6,5,11,11,10,10,10,6,6,6,6,6,5,5],[0,5,14,19,28,33,42,47,49,56,63,70,72,77,86,91,100,105,114,119,121,128,135,142]],[[8,8,8,8,9,9,9,11,11,11,10,10,8,8,8,8,9,9,9,11,11,11,10,10,7,8,8,8,8,8,9,9,11,11,10,10,7,7,7,7,8,8,9,9,11,11,10,10,6,6,6,7,8,8,9,9,9,10,10,10,6,6,4,4,4,3,3,3,9,9,9,10,6,6,4,5,5,3,3,3,3,2,1,1,6,6,4,5,5,3,3,3,3,2,1,0,6,6,4,5,6,2,2,2,2,2,1,0,6,4,4,5,6,1,1,1,1,1,1,0,6,4,5,5,6,0,0,1,1,1,1,0,6,6,6,6,6,0,0,0,0,0,0,0],[4,9,14,19,24,29,39,46,49,56,66,71,76,81,86,91,96,101,111,118,121,128,138,143]],[[4,4,5,5,6,6,6,6,6,6,7,7,4,4,5,5,6,6,6,0,0,7,7,7,4,4,4,5,5,6,6,0,0,7,7,7,4,4,4,4,6,6,6,0,0,0,0,7,4,4,4,4,6,6,6,0,0,0,0,7,3,3,1,1,1,1,1,0,0,8,8,7,3,3,1,1,1,2,9,9,9,8,8,8,3,3,3,1,1,2,9,9,9,8,8,8,2,2,2,1,1,2,9,9,9,8,11,11,2,2,2,2,2,2,9,10,10,10,11,11,2,2,10,10,10,10,10,10,10,10,11,11,2,2,10,10,10,10,10,10,10,10,11,11],[0,5,14,19,28,33,42,47,49,56,63,70,72,77,86,91,100,105,114,119,121,128,135,142]],[[6,6,5,5,5,5,5,5,0,0,0,0,6,6,5,10,10,10,10,5,0,0,1,1,6,5,5,10,11,11,10,5,0,0,1,1,6,6,6,11,11,11,9,5,5,5,5,1,6,6,6,11,11,11,9,9,5,5,5,1,6,6,11,11,9,9,9,9,4,4,5,1,6,6,11,11,9,9,4,4,4,4,5,1,6,7,7,11,11,8,4,4,4,4,1,1,7,7,7,8,8,8,3,3,3,4,1,1,7,7,7,8,8,8,3,2,2,2,1,1,7,7,3,3,3,3,3,2,2,2,1,1,7,7,3,2,2,2,2,2,2,2,1,1],[4,11,13,18,27,32,41,46,48,55,62,69,76,83,85,90,99,104,113,118,120,127,134,141]],[[6,6,6,6,6,6,4,4,4,3,3,2,6,6,6,5,5,6,4,4,4,3,3,2,6,6,6,5,5,4,4,4,4,4,3,2,6,7,7,5,5,4,5,0,0,3,3,2,7,7,7,5,5,5,5,0,0,0,0,2,7,7,7,5,5,9,9,0,1,0,0,2,7,7,7,9,9,9,9,1,1,0,0,2,7,7,7,9,9,9,10,1,1,1,2,2,8,8,7,9,9,9,10,1,1,1,2,1,8,9,9,9,9,9,10,1,1,1,1,1,8,9,11,11,11,11,10,10,10,1,1,1,9,9,11,11,11,11,10,10,10,1,1,1],[4,9,18,23,25,32,39,46,48,53,62,67,76,81,90,95,97,104,111,118,120,125,134,139]],[[9,9,9,9,9,9,11,11,11,11,10,10,9,9,9,9,9,9,11,10,10,10,10,10,8,8,9,9,9,9,10,10,10,10,10,10,8,8,8,9,9,2,2,2,2,2,3,3,7,7,8,1,1,2,2,2,2,3,3,3,7,8,8,1,1,1,2,2,2,3,3,3,7,0,0,1,1,1,1,3,3,3,3,3,7,0,0,1,1,1,1,3,3,3,4,4,7,0,0,1,0,1,1,5,5,3,4,4,7,0,0,0,0,5,5,5,4,4,4,4,7,0,0,0,0,6,5,5,5,4,4,4,7,6,6,6,6,6,5,5,5,4,4,4],[4,9,18,23,25,32,39,46,48,53,62,67,76,81,90,95,97,104,111,118,120,125,134,139]],[[2,3,3,3,11,11,11,11,11,11,10,10,2,2,3,3,11,11,11,11,11,11,10,10,2,2,3,3,11,11,11,11,11,10,10,9,2,2,0,4,4,4,4,4,4,9,9,9,2,2,0,0,0,4,4,4,4,9,9,9,2,0,0,0,0,6,5,5,5,9,9,9,2,0,0,0,6,6,5,5,5,9,9,9,2,0,0,0,6,6,6,5,5,9,9,9,2,1,1,0,6,6,6,8,8,8,9,9,2,1,1,0,6,6,6,8,7,7,7,7,1,1,1,1,6,6,6,7,7,7,7,7,1,1,1,1,6,6,6,6,7,7,7,7],[1,6,16,23,26,33,36,43,53,58,63,68,73,78,88,95,98,105,108,115,125,130,135,140]],[[1,1,1,1,1,8,8,8,8,8,7,7,1,1,0,0,0,8,8,8,8,8,7,7,1,1,0,0,10,10,10,10,8,8,7,7,2,2,2,0,10,10,10,10,9,7,7,7,2,2,2,0,0,10,10,10,9,7,7,7,2,2,2,2,0,10,10,10,9,6,6,7,2,2,2,2,0,0,10,9,9,6,6,7,3,3,2,4,4,11,10,10,10,6,6,6,3,3,3,4,4,11,10,10,10,6,6,6,3,3,3,4,4,11,10,10,10,5,5,5,3,3,3,3,4,11,11,11,11,5,5,5,3,3,3,3,4,5,5,5,5,5,5,5],[2,7,12,17,27,34,37,44,54,59,64,69,74,79,84,89,99,106,109,116,126,131,136,141]],[[11,11,11,11,11,11,3,3,3,3,4,4,11,11,2,2,2,11,3,3,3,4,4,4,11,11,2,2,2,11,2,2,3,4,4,4,11,10,10,2,2,2,2,2,3,4,4,4,11,10,9,2,1,1,1,5,5,4,4,4,11,10,9,9,9,1,1,5,5,5,5,4,11,10,9,9,9,1,1,5,5,6,4,4,9,9,9,9,9,1,1,0,0,6,6,6,9,9,9,9,9,1,0,0,0,0,0,6,9,7,7,7,7,0,0,0,0,0,6,6,8,7,8,8,7,7,7,0,0,0,6,6,8,8,8,8,7,7,7,7,6,6,6,6],[1,8,18,23,28,33,38,43,48,53,63,70,73,80,90,95,100,105,110,115,120,125,135,142]]],"13":[[[2,2,2,2,2,2,3,3,3,3,4,4,4,2,2,2,0,0,2,3,3,3,3,4,4,4,2,1,1,1,0,0,12,3,3,11,11,4,4,2,1,1,1,0,0,12,3,3,11,11,4,4,2,1,1,1,0,12,12,3,3,11,11,4,4,2,2,1,1,0,12,12,12,11,11,11,5,5,9,9,1,1,0,10,10,12,11,11,11,5,5,9,9,9,10,10,10,10,10,11,11,5,5,5,9,9,9,10,9,9,10,10,11,11,5,5,5,9,9,9,9,9,9,7,7,7,7,5,5,5,9,9,8,8,7,7,7,7,7,7,5,5,5,8,8,8,8,7,7,7,7,7,7,6,6,5,8,8,8,8,8,7,7,7,6,6,6,6,6],[1,6,10,17,21,25,28,32,36,39,43,47,54,58,63,65,69,74,80,85,89,91,96,100,107,111,115,118,122,126,133,137,142,144,148,153,159,164,168]],[[6,6,7,7,7,7,7,7,7,7,7,7,7,6,6,7,10,10,9,9,9,9,9,8,8,8,6,10,10,10,10,9,9,9,9,9,8,8,8,6,10,10,10,10,10,9,9,9,9,8,8,8,6,10,10,11,10,10,9,9,11,12,12,8,8,6,6,6,11,11,11,11,11,11,12,12,12,12,6,6,6,6,2,2,2,2,2,12,12,12,12,5,6,6,6,2,1,2,2,2,12,12,12,12,5,5,6,6,3,1,1,1,1,1,0,0,0,5,5,3,3,3,4,4,4,1,1,0,0,0,5,5,3,3,3,4,4,4,1,1,0,0,0,5,5,4,4,4,4,4,1,1,1,0,0,0,5,4,4,4,4,4,4,0,0,0,0,0,0],[3,7,11,14,18,22,29,33,38,40,44,49,55,60,64,66,71,75,82,86,90,93,97,101,104,108,112,119,123,128,130,134,139,145,150,154,156,161,165]],[[2,2,2,2,3,3,3,5,5,5,5,5,6,2,2,2,2,3,3,3,4,5,5,7,7,6,2,2,2,2,3,3,3,4,4,4,7,7,6,1,1,1,1,3,3,3,4,4,4,7,7,6,1,1,1,1,3,3,3,4,7,7,7,7,6,1,1,1,1,3,3,3,3,7,6,7,7,6,1,1,0,1,12,12,12,12,7,6,6,6,6,0,0,0,1,12,12,12,12,7,7,7,8,8,0,0,0,1,11,12,12,11,11,11,7,8,8,0,0,10,10,11,11,11,11,11,11,8,8,8,10,10,10,10,11,11,11,11,11,11,8,8,8,9,10,10,10,10,10,10,10,10,10,8,8,8,9,9,9,9,9,9,9,9,9,9,9,9,8],[3,7,11,14,18,22,29,33,38,39,44,48,54,59,63,65,69,74,80,84,89,91,95,99,106,110,114,121,125,129,131,136,140,146,151,155,157,161,166]],[[8,8,8,8,8,9,9,9,9,9,9,10,10,8,8,8,8,9,9,11,11,11,10,10,10,10,8,8,8,8,9,9,11,11,10,10,10,12,12,8,8,8,8,7,11,11,11,10,10,10,12,12,8,8,6,6,7,11,11,11,12,10,10,12,12,6,6,6,6,7,7,7,7,12,12,12,12,12,6,6,6,6,6,6,7,7,12,12,12,12,12,5,5,5,3,3,3,3,1,1,1,1,1,1,5,4,4,4,3,3,3,0,0,0,1,1,1,5,4,4,4,3,3,3,0,0,0,1,1,1,5,5,5,4,3,3,0,0,0,0,0,0,1,5,5,5,5,5,3,0,0,0,2,2,0,2,5,5,5,5,5,3,3,2,2,2,2,2,2],[1,6,10,17,21,25,28,32,36,39,43,47,54,58,63,65,69,74,80,85,89,91,96,100,107,111,115,118,122,126,133,137,142,144,148,153,159,164,168]],[[2,2,2,2,2,2,2,2,2,2,2,2,2,3,2,2,3,3,3,0,0,0,1,1,1,1,3,3,3,3,3,3,0,0,0,1,1,5,5,3,3,3,3,4,0,0,0,0,0,1,5,6,3,3,3,3,4,4,4,4,5,0,1,5,6,10,10,10,10,4,4,5,5,5,5,5,5,6,9,10,10,10,4,4,5,5,5,5,6,6,6,9,10,10,11,11,11,11,11,5,5,6,6,6,9,10,10,11,8,8,8,11,11,11,6,6,6,9,11,11,11,8,8,8,12,12,12,6,6,6,9,9,11,11,8,8,12,12,12,12,12,12,6,8,9,8,8,8,8,12,12,12,7,7,12,7,8,8,8,8,8,8,7,7,7,7,7,7,7],[1,5,10,16,21,25,27,32,36,43,47,51,54,58,62,65,69,73,80,84,89,91,95,100,106,111,115,117,122,126,133,137,141,144,148,152,159,163,168]],[[0,0,1,1,1,2,2,2,2,2,2,2,2,0,0,1,1,9,9,10,10,2,2,12,12,2,0,0,0,1,9,10,10,10,2,2,12,12,2,0,0,0,1,9,11,11,10,12,12,12,12,2,0,0,1,1,9,11,11,11,12,12,12,11,2,7,7,7,7,9,11,11,11,11,11,11,11,2,6,6,7,7,9,9,11,11,11,11,3,3,2,6,6,7,7,9,9,11,11,11,11,3,3,3,6,7,7,7,9,9,9,9,4,4,3,3,3,6,7,7,7,8,8,9,9,5,4,3,3,4,6,6,8,7,8,9,9,9,5,4,4,4,4,6,6,8,8,8,9,9,9,5,5,4,4,4,6,6,6,6,6,6,5,5,5,5,4,4,4],[0,4,9,15,20,24,26,31,35,42,46,50,53,57,61,68,72,77,79,83,88,94,99,103,105,110,114,121,125,129,132,136,140,143,147,151,158,162,167]],[[0,0,0,2,2,2,2,2,2,3,3,3,4,0,0,0,2,2,2,2,2,2,3,4,4,4,0,0,0,2,2,2,3,3,3,3,4,4,4,1,0,0,2,2,1,5,5,5,5,4,4,4,1,1,1,1,1,1,5,5,5,5,4,4,4,10,10,10,10,1,1,5,5,5,5,4,4,4,10,10,10,10,6,6,6,6,5,6,7,12,12,10,10,10,10,6,6,6,6,6,6,7,11,12,10,9,10,10,6,6,6,6,7,7,7,11,12,10,9,9,9,8,8,8,7,7,7,7,11,12,10,9,9,9,8,8,8,8,11,11,11,11,12,10,8,8,8,8,8,8,8,11,11,12,12,12,10,11,11,11,11,11,11,11,11,11,12,12,12],[2,7,11,13,17,22,28,32,37,39,43,47,54,58,62,69,73,77,79,84,88,94,99,103,105,109,114,120,124,129,131,135,139,146,150,154,156,161,165]],[[1,1,1,1,0,0,0,0,0,4,4,4,4,1,3,3,1,0,0,0,0,0,4,5,5,4,1,3,3,4,4,4,4,4,4,4,5,4,4,1,3,3,4,4,4,6,6,6,6,5,5,5,1,2,3,3,3,4,6,6,7,6,6,6,5,1,2,2,2,2,2,7,7,7,6,6,6,6,1,2,2,2,2,2,7,7,7,12,12,6,6,1,1,1,1,7,7,7,7,7,12,12,12,12,8,8,1,1,7,8,8,11,11,11,12,12,12,8,8,8,8,7,8,8,11,11,11,12,12,12,9,9,9,8,8,8,8,10,11,11,11,11,12,9,9,9,8,8,8,8,10,10,10,11,11,12,9,9,9,9,9,9,10,10,10,10,11,12,12],[0,4,8,15,19,23,30,34,38,40,45,49,55,60,64,66,70,75,81,85,90,92,96,100,107,111,115,117,122,126,132,137,141,143,147,152,158,162,167]],[[11,12,12,12,0,0,1,1,1,2,2,2,2,11,11,11,12,0,0,1,1,1,2,2,2,2,11,11,11,12,0,0,0,1,1,1,3,2,2,11,11,11,12,0,0,0,1,4,4,3,3,3,11,11,11,12,12,0,0,1,4,4,3,3,3,11,11,10,10,10,0,1,1,4,3,3,3,3,11,11,10,9,10,0,1,1,4,4,4,3,3,11,11,10,9,9,0,0,0,4,4,4,5,5,9,9,9,9,9,7,7,7,7,7,4,5,5,8,9,9,9,9,7,7,7,7,7,4,4,5,8,8,8,8,7,7,7,7,7,5,5,5,5,8,8,8,8,7,7,7,6,6,5,5,5,5,8,8,7,7,7,6,6,6,6,6,5,5,5],[3,7,12,14,18,23,29,34,38,40,45,49,56,60,64,67,71,75,78,82,86,93,97,102,104,108,113,119,124,128,130,135,139,146,150,154,157,161,165]],[[8,8,9,9,9,9,9,9,9,10,10,10,10,8,8,8,9,9,9,9,12,12,11,11,11,10,8,8,8,9,9,0,0,12,12,11,11,11,10,8,8,8,9,9,0,0,0,12,10,11,11,10,7,7,7,9,9,0,0,0,12,10,10,10,10,7,7,6,6,6,0,0,1,12,10,10,10,10,7,7,6,6,6,0,0,1,12,12,12,10,10,7,7,6,5,5,5,1,1,12,12,12,2,2,7,7,5,5,5,5,1,1,1,1,12,2,2,7,7,5,5,5,4,4,4,4,1,1,2,2,7,7,5,5,4,4,3,3,4,3,3,3,2,5,5,5,5,4,3,3,3,3,3,3,3,2,4,4,4,4,4,3,3,3,3,3,3,3,2],[1,5,9,16,20,24,26,31,35,41,46,50,52,56,61,67,71,76,78,82,86,93,97,101,108,112,116,118,123,127,133,138,142,144,148,153,159,163,168]],[[5,5,5,5,7,7,7,7,7,7,8,8,8,5,5,5,5,7,7,7,7,7,7,8,8,8,5,5,5,6,7,1,1,0,0,0,0,8,8,5,5,6,6,7,1,1,0,0,0,0,0,8,5,5,6,6,7,1,0,0,0,0,0,0,8,4,4,4,6,7,1,0,0,10,10,10,9,8,4,4,4,6,6,1,10,10,10,10,10,9,9,4,4,1,1,1,1,11,11,11,10,9,9,9,4,4,1,1,1,2,2,2,11,10,9,9,9,4,3,3,2,2,2,2,2,11,10,10,10,9,4,3,3,2,2,2,12,11,11,12,12,12,12,3,3,3,2,2,2,12,12,12,12,12,12,12,3,3,2,2,2,2,12,12,12,12,12,12,12],[2,7,11,13,18,22,29,33,37,40,44,48,55,59,64,66,70,75,81,86,90,92,97,101,108,112,116,119,123,127,130,134,138,145,149,154,156,160,165]],[[5,5,5,5,5,3,3,3,3,3,3,3,3,5,5,4,4,4,3,2,2,2,2,2,3,3,5,5,4,4,4,3,2,0,0,0,0,0,0,5,5,4,4,4,3,2,0,0,0,0,0,0,5,5,4,3,3,3,2,2,1,1,1,1,1,6,6,4,3,3,3,2,2,9,9,9,1,1,6,6,4,4,4,3,9,9,9,9,9,1,1,6,6,6,8,8,9,9,12,12,10,11,11,11,6,6,6,8,8,8,12,12,12,10,11,10,11,6,6,6,8,8,8,12,12,12,10,10,10,11,6,6,7,8,8,8,12,12,12,11,11,11,11,7,7,7,8,8,8,12,12,12,11,11,11,11,7,7,7,8,8,8,12,12,11,11,11,11,11],[0,4,8,15,19,23,30,34,38,40,45,49,55,60,64,66,70,75,81,85,90,92,96,100,107,111,115,117,122,126,132,137,141,143,147,152,158,162,167]],[[6,6,6,6,6,8,8,8,8,8,8,8,8,6,5,5,6,6,8,9,9,9,9,9,9,9,6,6,5,7,7,8,9,10,10,11,11,9,9,6,6,5,7,7,7,9,10,11,11,11,11,11,6,6,5,7,7,7,9,10,11,11,11,11,11,6,6,5,5,5,9,9,10,11,11,11,11,11,5,5,5,5,5,9,10,10,11,11,12,12,12,5,4,4,4,4,9,9,3,3,12,12,12,12,4,4,4,4,3,3,3,3,3,12,12,12,12,4,4,4,4,3,3,3,3,3,12,12,12,12,0,0,0,0,0,0,1,2,3,2,2,2,2,0,0,0,0,0,0,1,2,2,2,1,1,2,0,0,0,0,0,0,1,1,1,1,1,2,2],[3,8,12,14,18,23,29,33,38,40,44,48,55,59,63,65,70,74,80,85,89,91,95,100,106,110,115,117,121,125,132,136,140,147,151,155,157,162,166]],[[1,1,1,2,2,2,2,2,2,2,2,2,2,1,0,0,2,2,0,3,3,3,3,2,2,2,1,0,0,0,0,0,3,9,9,9,9,2,2,1,0,4,4,4,4,3,9,9,9,9,9,9,1,0,4,4,4,4,3,9,9,9,10,10,10,1,0,5,4,4,4,4,9,10,10,10,10,10,1,0,5,5,4,4,4,9,10,11,11,11,11,1,0,5,5,4,4,4,8,12,12,12,12,11,1,1,5,8,8,8,8,8,12,12,12,12,11,5,5,5,8,8,8,8,7,12,12,12,12,11,5,5,5,5,5,6,7,7,12,12,12,12,11,5,5,5,5,5,6,7,7,7,7,11,11,11,6,6,6,6,6,6,7,7,7,7,11,11,11],[2,6,11,13,17,21,28,32,36,43,47,51,53,58,62,68,73,77,79,83,88,94,98,103,105,109,113,120,124,128,130,135,139,145,150,154,156,160,165]],[[4,4,4,4,4,5,5,5,5,5,6,6,6,3,3,4,4,4,5,5,5,6,6,6,6,6,3,3,2,2,4,4,4,4,6,6,6,6,6,3,3,3,2,2,12,12,12,12,12,6,6,6,3,3,3,2,2,11,11,12,12,12,7,7,7,3,3,3,2,2,11,11,12,8,7,7,7,7,3,3,2,2,2,11,12,12,8,8,8,7,7,3,3,2,11,11,11,12,12,8,8,8,7,7,3,3,2,11,11,11,12,12,9,9,9,9,9,1,1,2,11,11,11,11,11,10,9,9,9,9,1,1,1,1,0,0,0,11,10,9,9,9,9,1,1,1,1,0,0,0,11,10,10,10,9,9,0,0,0,0,0,0,0,10,10,10,10,9,9],[0,5,9,16,20,24,27,31,35,42,46,51,53,57,62,68,73,77,79,84,88,95,99,103,106,110,114,117,121,125,132,136,141,143,147,152,158,163,167]],[[10,10,11,11,11,11,11,11,11,11,11,11,11,10,10,10,10,11,11,11,11,12,12,12,12,12,10,10,10,10,11,11,11,11,12,12,12,7,7,10,10,9,9,9,9,8,8,8,8,8,7,7,9,9,9,8,8,9,8,8,6,6,8,8,7,9,9,9,8,8,8,8,8,6,6,7,7,7,5,5,5,5,5,5,8,8,6,6,7,7,7,5,5,4,4,4,5,5,5,6,6,7,7,7,3,3,4,4,4,5,5,5,6,6,0,0,0,3,3,4,3,2,1,1,5,5,5,0,0,0,3,3,3,3,2,1,1,1,1,0,0,0,0,3,3,3,2,2,1,2,1,1,0,0,0,0,3,3,3,2,2,2,2,1,1,1,1,0,0],[1,6,10,16,21,25,27,31,36,42,46,51,53,57,61,68,72,76,78,83,87,93,98,102,104,108,113,119,123,128,130,134,138,145,149,153,160,164,168]],[[2,2,2,2,2,0,0,0,0,0,0,0,0,2,2,2,2,2,0,1,1,1,0,0,0,0,2,2,2,2,1,1,1,1,1,0,0,0,0,3,3,3,3,3,3,4,4,4,4,4,4,4,3,3,3,3,3,3,4,5,5,5,5,5,5,3,3,3,4,4,4,4,5,5,5,6,5,5,10,10,10,10,10,10,9,9,5,5,6,6,6,10,10,10,10,9,9,9,9,5,5,5,6,6,10,10,11,10,9,9,9,9,5,5,5,6,6,12,12,11,11,11,11,8,9,7,7,7,7,6,12,11,11,11,11,11,8,8,8,8,8,7,7,12,11,11,11,11,11,8,8,8,8,8,7,7,12,12,12,11,11,11,8,8,8,8,8,7,7],[0,4,8,15,19,23,30,34,38,40,45,49,55,60,64,66,70,75,81,85,90,92,96,100,107,111,115,117,122,126,132,137,141,143,147,152,158,162,167]],[[2,2,2,2,2,1,1,1,1,1,0,0,0,2,2,2,2,2,1,1,1,1,1,0,0,0,2,2,2,2,2,2,2,2,1,0,0,0,0,2,2,4,4,4,4,10,10,10,10,10,11,11,3,2,4,4,4,4,9,9,10,10,10,10,11,3,4,4,4,4,4,5,9,9,9,9,9,11,3,4,5,5,5,5,5,9,9,9,9,9,11,3,4,5,5,5,8,8,9,9,9,9,11,11,3,4,5,5,5,8,8,8,8,8,9,11,11,6,6,5,6,6,8,8,8,12,12,11,11,11,6,6,6,6,6,7,8,8,12,12,12,11,11,6,6,6,6,6,7,12,12,12,12,12,11,11,7,7,7,7,7,7,12,12,12,12,12,11,11],[3,8,12,14,19,23,30,34,38,41,45,49,52,56,60,67,71,76,78,82,87,93,98,102,104,109,113,120,124,128,131,135,139,146,150,155,157,161,166]],[[4,4,3,3,3,3,3,3,3,3,3,3,3,4,4,4,5,5,6,6,3,3,2,3,3,3,4,4,4,5,5,6,7,7,7,2,2,3,3,5,5,5,5,5,6,6,6,7,7,2,2,2,9,9,9,5,5,6,6,6,7,7,2,2,2,9,9,9,5,5,5,8,8,7,7,7,7,2,9,9,9,8,8,8,8,8,7,7,7,7,2,9,9,8,8,8,8,0,0,7,7,1,1,2,9,9,0,0,0,0,0,0,0,0,1,1,1,9,0,0,10,10,11,11,11,11,0,0,1,1,9,10,10,10,10,11,12,12,11,0,0,1,1,11,11,11,11,10,11,12,12,11,11,12,1,1,11,11,11,11,11,11,12,12,12,12,12,1,1],[0,4,8,15,19,24,26,30,35,41,46,50,52,57,61,68,72,76,79,83,87,94,98,103,105,109,114,120,125,129,131,136,140,147,151,155,158,162,166]],[[6,6,6,6,6,6,6,6,6,6,6,6,7,6,5,5,12,12,12,12,7,7,7,7,7,7,6,6,5,12,12,12,12,7,8,8,8,7,7,6,6,5,12,12,11,12,12,12,12,8,8,8,6,6,5,5,0,11,11,11,11,12,12,9,8,4,4,5,5,0,0,0,11,11,12,12,9,9,4,4,5,5,0,0,0,11,9,9,9,9,9,4,4,5,5,0,0,0,11,9,9,9,9,9,4,1,1,1,0,0,0,10,10,10,10,9,9,4,1,1,1,0,1,2,2,2,10,10,9,10,3,1,1,1,1,1,2,2,2,10,10,10,10,3,1,1,1,1,1,3,3,2,2,2,10,10,3,3,3,3,3,3,3,3,3,2,2,10,10],[4,8,12,14,19,23,29,34,38,40,44,49,55,59,64,66,70,74,81,85,89,91,96,100,106,111,115,117,121,126,132,136,141,143,147,151,158,162,166]],[[5,5,5,5,5,5,5,5,3,3,3,3,3,5,6,6,8,8,5,5,5,3,3,3,0,3,5,6,6,7,8,5,5,5,3,3,4,0,2,6,6,6,7,8,4,4,4,4,4,4,0,2,6,6,6,7,8,8,8,4,4,0,0,0,2,7,6,6,7,8,8,8,8,0,0,0,0,2,7,6,6,7,10,10,10,8,0,0,0,0,2,7,7,7,7,10,10,10,8,8,0,0,0,2,7,7,12,12,10,10,10,9,8,8,8,0,2,12,12,12,12,10,10,10,9,9,9,9,1,2,12,11,11,12,10,10,10,9,9,1,1,1,1,12,11,11,12,11,11,10,10,1,1,1,1,1,12,12,11,11,11,11,10,10,1,1,1,1,1],[0,4,8,15,19,23,30,34,38,40,45,49,55,60,64,66,70,75,81,85,90,92,96,100,107,111,115,117,122,126,132,137,141,143,147,152,158,162,167]],[[1,1,1,1,11,11,11,11,12,12,12,12,12,1,1,0,0,11,11,11,11,12,12,12,12,12,1,1,0,0,0,0,11,12,12,8,8,8,8,1,2,2,0,0,0,11,11,8,8,8,8,8,2,2,2,2,0,0,11,11,8,8,8,7,7,2,2,2,2,0,0,11,8,8,8,9,9,7,2,2,2,3,3,3,10,8,9,9,9,9,7,2,3,3,3,3,3,10,10,10,9,9,9,7,2,3,3,3,3,3,10,10,9,9,9,9,7,4,4,4,4,3,3,6,6,6,6,9,9,7,4,5,5,4,3,3,6,6,6,6,9,9,6,4,5,5,4,3,3,6,5,6,6,6,6,6,4,4,5,5,5,5,5,5,6,6,6,6,6],[3,7,11,13,18,22,28,33,37,39,43,48,54,58,63,65,69,73,80,84,88,95,99,103,105,110,114,120,125,129,131,135,140,146,150,155,157,161,165]],[[8,8,8,7,2,2,2,2,2,2,2,1,1,8,8,8,7,2,2,2,2,2,12,1,1,1,9,9,8,7,7,7,2,2,3,12,1,1,1,9,9,9,7,7,7,2,2,3,12,1,1,1,9,9,9,7,7,7,3,3,3,12,1,1,1,9,7,7,7,7,6,3,12,12,12,0,0,0,9,7,7,7,7,6,3,12,12,12,0,0,0,9,9,9,10,10,6,3,4,4,12,12,12,0,9,9,10,10,10,6,3,4,4,4,4,12,0,10,10,10,6,6,6,5,5,5,5,4,12,12,10,10,10,6,6,5,5,5,5,5,4,4,12,10,10,10,6,6,5,5,11,11,5,5,4,12,10,10,10,11,11,11,11,11,11,11,11,11,11],[2,7,11,13,17,22,28,32,37,39,43,47,54,58,62,69,73,77,79,84,88,94,99,103,105,109,114,120,124,129,130,135,139,146,150,154,157,161,165]],[[8,8,8,8,10,10,10,10,10,10,11,12,12,8,8,8,9,10,10,10,11,11,10,11,12,12,8,8,8,9,9,9,10,11,11,11,11,12,12,8,7,7,9,9,9,10,10,12,12,12,12,12,8,7,7,10,10,10,10,10,12,12,12,1,1,8,7,7,3,3,3,1,1,1,1,1,1,1,8,7,7,3,3,3,1,1,2,0,0,0,1,8,7,7,6,3,3,1,1,2,0,0,0,1,7,7,6,6,3,3,1,1,2,2,0,0,0,6,6,6,4,4,2,2,2,2,2,2,0,0,6,6,6,4,4,4,4,4,2,2,2,4,4,6,6,6,4,4,4,4,4,4,4,4,4,4,6,6,6,6,5,5,5,5,5,5,5,5,5],[1,6,10,16,21,25,27,31,36,42,46,51,53,57,61,68,72,76,78,83,87,93,98,102,104,108,113,119,123,128,130,134,138,145,149,153,160,164,168]],[[12,12,12,12,12,12,12,11,11,11,11,11,11,12,12,12,11,11,11,11,11,11,11,10,10,11,1,1,11,11,10,10,10,10,10,10,10,10,11,1,1,0,10,10,9,9,8,8,8,8,10,10,1,0,0,9,9,9,8,8,8,8,8,7,7,1,0,0,0,9,9,8,8,8,8,8,8,7,1,0,0,0,6,6,6,6,6,6,6,6,7,1,0,2,2,6,6,6,6,5,5,7,6,7,1,0,2,2,6,6,6,6,5,5,7,7,7,1,0,2,3,3,3,6,6,5,5,4,4,4,1,2,2,3,3,3,3,3,3,5,4,4,4,1,2,2,3,3,3,3,3,3,5,4,4,4,1,2,2,3,4,4,4,4,4,4,4,4,4],[0,4,8,15,19,23,30,34,38,40,45,49,55,60,64,66,70,75,81,85,90,92,96,100,107,111,115,117,122,126,132,137,141,143,147,152,158,162,167]],[[2,2,2,2,2,2,2,2,2,2,2,2,1,2,2,2,3,3,2,2,0,0,0,0,1,1,7,7,2,2,3,3,0,0,0,0,0,1,1,7,7,7,7,3,3,0,0,0,1,1,1,1,7,8,6,6,3,3,3,0,0,1,12,12,12,8,8,6,4,4,4,4,0,1,1,12,12,12,8,6,6,4,4,4,12,12,12,12,12,12,12,8,6,6,6,4,4,11,11,11,11,11,12,12,8,8,8,6,4,5,5,11,11,11,11,12,12,8,8,8,6,5,5,5,11,11,11,10,10,10,8,8,8,6,5,5,5,5,5,11,10,10,10,8,8,9,5,5,5,5,5,5,11,10,10,9,8,8,9,9,9,9,9,9,9,9,9,9,9],[1,5,9,16,20,24,26,31,35,41,46,50,52,56,61,67,71,76,78,82,86,93,97,101,108,112,116,118,123,127,133,138,142,144,148,153,159,163,168]],[[0,0,0,0,1,1,1,1,1,3,3,3,3,0,0,0,0,0,0,1,1,1,3,2,3,3,0,0,10,10,0,0,7,7,2,2,2,3,3,10,10,10,10,0,0,7,7,2,2,3,3,3,10,10,10,10,8,8,7,7,2,2,3,3,3,10,10,10,8,8,8,7,7,2,2,4,3,3,10,9,10,8,8,7,7,7,2,2,4,4,4,10,9,9,9,8,7,7,6,6,6,5,5,4,10,10,10,9,8,8,8,6,6,6,5,5,4,11,11,10,9,8,8,8,6,6,6,5,5,4,11,11,11,9,8,8,8,12,12,5,5,5,4,11,12,12,9,9,9,8,12,12,5,5,5,4,12,12,12,12,12,12,12,12,12,5,5,4,4],[0,4,8,15,19,23,30,34,38,40,45,49,55,60,64,66,70,75,81,85,90,92,96,100,107,111,115,117,122,126,132,137,141,143,147,152,158,162,167]],[[12,12,12,12,7,7,7,7,7,7,6,6,6,12,12,12,12,7,8,8,8,7,7,6,6,6,12,9,9,8,8,8,8,8,0,6,6,6,6,12,9,9,8,8,8,8,0,0,5,6,6,6,12,9,9,8,8,8,8,0,5,5,6,6,6,12,9,9,9,0,0,0,0,5,5,5,6,6,12,10,10,9,0,0,0,1,5,5,5,5,5,12,10,10,10,0,0,0,1,1,1,4,4,4,12,12,12,10,0,0,0,1,1,1,4,4,4,11,11,12,10,2,1,1,1,1,1,3,4,4,11,12,12,10,2,2,2,2,2,2,3,4,4,11,11,11,10,10,2,2,2,2,2,3,4,4,11,11,10,10,10,2,2,2,3,3,3,4,4],[2,6,11,13,17,22,28,33,37,39,44,48,55,59,63,66,70,74,81,85,90,92,96,101,107,112,116,118,123,127,134,138,142,145,149,153,156,160,164]],[[3,3,3,2,2,2,2,2,11,11,11,11,11,3,3,3,2,1,2,2,2,11,11,11,12,12,3,3,2,2,1,1,1,1,1,11,11,12,12,3,3,3,3,3,3,1,1,1,11,12,12,12,5,5,5,5,5,3,1,1,11,11,12,12,12,5,6,6,4,4,4,4,1,11,11,11,12,12,5,6,6,4,4,4,4,1,1,0,11,11,11,6,6,6,8,8,4,4,0,0,0,0,0,10,6,6,6,8,8,8,8,0,0,0,0,0,10,6,6,6,8,8,8,8,0,0,0,0,0,10,6,6,6,7,8,8,8,9,9,9,9,9,10,6,7,7,7,7,8,8,9,9,9,9,10,10,6,7,7,7,7,8,8,9,9,9,9,10,10],[1,5,9,16,20,24,26,31,35,41,46,50,52,56,61,67,71,76,78,82,86,93,97,101,108,112,116,118,123,127,133,138,142,144,148,153,159,163,168]],[[12,12,12,12,12,11,11,4,4,5,5,5,5,12,12,12,12,12,12,11,4,4,5,5,5,5,11,11,11,11,11,11,11,4,4,5,5,5,5,10,1,1,1,1,0,4,4,4,4,5,5,5,10,1,0,0,0,0,4,4,4,4,5,5,5,10,1,0,0,0,0,0,3,4,4,3,3,5,10,1,0,0,0,0,0,3,3,3,3,2,6,10,1,1,1,1,0,0,2,2,2,2,2,6,10,10,9,9,1,2,2,2,2,2,7,7,6,10,10,9,9,8,8,2,2,2,2,7,7,6,10,9,9,9,8,8,8,8,8,8,7,7,6,10,9,9,9,9,8,8,8,8,8,7,6,6,10,10,10,9,9,8,8,8,8,8,7,6,6],[0,4,8,15,19,24,26,30,35,41,46,50,52,57,61,68,72,76,79,83,87,94,98,103,105,109,114,120,125,129,131,136,140,147,151,155,158,162,166]],[[5,5,5,4,4,4,4,4,3,3,3,3,3,5,5,5,4,4,4,5,12,12,12,3,3,3,5,5,5,5,5,5,5,12,12,12,3,3,3,5,9,10,10,10,11,11,12,12,12,3,3,3,5,9,10,10,10,11,11,11,12,12,2,2,2,5,9,10,10,10,11,11,11,11,11,2,0,0,5,9,10,10,10,10,10,10,11,11,2,0,0,5,9,9,8,8,10,10,2,2,2,2,0,0,5,5,7,7,8,8,8,2,1,1,1,0,0,5,5,7,7,7,7,8,8,1,1,1,0,0,6,7,7,7,7,7,7,8,1,1,1,0,0,6,6,6,7,7,7,7,8,1,1,1,0,0,6,6,6,7,7,7,7,7,1,1,1,0,0],[3,7,11,14,18,22,29,33,38,40,44,49,55,60,64,66,71,75,82,86,90,93,97,101,104,108,112,119,123,128,130,134,139,145,150,154,156,161,165]],[[9,9,9,9,9,8,8,8,8,8,8,8,8,9,10,10,10,9,8,8,8,8,8,8,8,8,10,10,10,10,0,0,0,8,8,7,7,7,7,10,10,11,11,0,1,0,8,7,7,7,7,7,10,10,11,11,0,1,1,1,7,7,7,7,7,10,10,11,0,0,1,1,1,1,1,7,7,6,10,10,11,0,0,1,1,1,1,1,6,6,6,10,10,11,11,1,1,1,1,4,4,6,6,5,11,11,11,11,2,2,2,4,4,4,6,6,5,11,11,11,12,2,2,2,3,4,4,5,5,5,12,12,12,12,2,2,2,3,4,4,4,5,5,12,12,3,2,2,2,2,3,3,4,4,5,5,12,12,3,3,3,3,3,3,3,4,4,5,5],[2,7,11,13,17,22,28,32,37,39,43,47,54,58,62,69,73,77,79,84,88,94,99,103,105,109,114,120,124,129,130,135,139,146,150,154,157,161,165]]],"17":[[[13,12,12,12,11,11,11,11,11,11,11,11,7,7,6,6,6,13,12,12,12,11,11,11,10,10,11,11,11,7,7,7,6,6,13,13,13,12,11,11,11,10,10,11,11,7,7,7,7,6,6,13,13,13,12,11,11,11,10,10,7,7,7,5,5,6,6,6,13,13,13,12,11,9,9,10,10,7,7,7,5,6,6,5,5,13,13,13,12,11,9,9,10,10,9,9,8,5,5,5,5,5,13,13,13,14,14,9,9,10,10,10,9,8,5,5,5,5,5,14,13,13,14,14,9,9,9,9,9,9,8,5,5,5,5,5,14,14,14,14,15,9,9,9,8,8,8,8,5,5,4,4,5,14,14,14,14,15,9,9,9,8,8,8,4,4,4,4,4,4,14,14,14,14,15,2,2,9,8,1,1,4,4,4,4,4,4,14,14,15,15,15,2,2,2,1,1,1,1,1,1,1,1,4,14,14,15,15,15,2,2,2,2,0,0,0,0,1,1,1,4,14,14,16,16,16,16,2,2,2,0,0,0,0,1,1,1,4,14,14,16,16,16,16,3,2,2,0,0,0,0,1,1,1,4,16,16,16,16,16,16,3,2,2,0,0,0,0,0,1,1,3,16,16,16,16,16,16,3,3,3,3,3,3,3,3,3,3,3],[1,5,10,14,20,24,29,33,35,39,43,48,54,58,62,67,69,73,77,81,88,92,96,100,102,107,111,115,121,126,130,134,136,140,145,149,155,159,164,168,170,174,178,183,189,193,197,202,204,208,212,216,223,227,231,235,242,246,250,254,256,261,265,269,275,280,284,288]],[[7,7,7,7,4,4,4,4,3,3,3,2,2,0,0,0,0,7,7,7,7,4,3,4,4,3,3,3,2,2,0,0,0,0,7,7,7,7,4,3,3,3,3,3,2,2,2,2,0,0,0,7,7,7,6,4,4,4,3,3,3,3,3,2,2,0,0,0,7,7,7,6,6,6,4,3,3,3,3,3,2,1,1,1,1,7,7,7,6,6,6,4,5,5,5,5,5,2,1,1,1,1,7,7,8,8,8,6,4,4,5,5,5,5,5,5,1,1,1,10,10,9,9,8,6,6,6,5,5,5,5,5,5,1,1,1,10,10,9,9,8,8,8,6,6,6,6,5,5,5,1,1,1,10,10,9,9,8,8,9,6,6,6,6,16,16,16,15,15,15,10,10,10,9,9,9,9,6,6,6,6,16,16,16,15,15,15,10,10,9,9,9,9,9,6,6,13,13,16,16,16,16,16,15,11,11,9,9,9,12,12,13,13,13,13,16,15,15,15,15,15,11,11,11,11,11,12,12,12,12,13,13,16,15,15,14,14,14,12,12,11,11,11,11,11,11,12,13,14,14,14,15,14,14,14,12,12,12,12,12,11,11,11,12,13,14,14,14,15,15,15,14,12,12,12,12,12,12,12,12,12,14,14,14,14,14,14,14,14],[1,5,9,14,20,24,29,33,35,39,44,48,54,59,63,67,69,74,78,82,89,93,97,101,104,108,112,116,119,123,127,131,138,142,146,151,153,157,161,166,172,176,181,185,187,191,196,200,206,211,215,219,221,226,230,234,241,245,249,254,256,260,264,268,275,279,283,287]],[[5,5,5,5,6,6,6,6,6,12,12,12,12,12,12,12,12,5,5,5,5,5,7,6,6,6,12,12,12,12,12,12,12,12,5,5,5,5,5,7,7,6,6,12,12,10,11,12,12,13,13,4,4,4,5,5,7,7,7,7,7,7,10,11,12,12,12,13,4,4,4,5,4,7,7,7,7,7,7,10,11,11,11,12,13,4,4,4,4,4,7,7,7,7,10,10,10,11,11,11,11,13,4,4,4,4,4,7,8,8,8,10,16,16,11,11,13,13,13,4,4,4,8,8,8,8,8,8,10,10,16,16,16,13,14,14,4,4,4,8,8,10,10,10,10,10,10,16,16,16,16,14,14,3,8,8,8,8,10,9,10,10,0,16,16,16,16,16,14,14,3,9,9,9,9,9,9,9,9,0,16,16,16,16,16,14,14,3,9,9,9,9,9,9,9,9,0,0,16,16,16,16,14,14,3,9,9,3,3,9,9,2,2,2,0,15,15,16,16,14,14,3,3,3,3,3,3,2,2,2,2,0,0,15,15,15,14,14,3,3,3,3,1,2,2,2,2,2,2,0,15,15,15,15,14,1,1,1,1,1,2,2,2,2,2,2,0,14,15,15,15,14,1,1,1,1,1,1,1,1,0,0,0,0,14,14,14,14,14],[0,4,8,12,19,23,27,31,38,42,46,50,52,57,61,65,71,76,80,84,86,90,95,99,105,109,114,118,120,124,128,133,139,143,147,152,154,158,162,166,173,177,181,185,187,192,196,200,206,211,215,219,221,225,230,234,240,244,249,253,255,259,263,268,274,278,282,287]],[[15,15,13,13,13,13,13,13,13,12,12,12,12,12,12,5,5,15,16,13,13,13,10,10,11,11,11,11,11,11,11,12,5,5,15,16,13,13,13,10,11,11,11,11,11,12,12,11,12,5,5,15,16,13,13,13,10,11,11,11,11,11,12,12,12,12,5,4,15,16,13,10,10,10,11,11,5,5,5,5,5,5,5,5,4,15,16,13,10,10,10,11,11,6,6,4,4,5,5,5,5,4,15,16,13,9,9,9,9,9,9,6,4,4,4,4,4,4,4,15,16,13,13,9,9,8,8,9,6,4,4,3,3,3,3,3,15,15,13,13,8,8,8,9,9,6,6,4,4,3,3,3,3,15,15,13,13,8,8,8,8,8,8,6,6,6,6,6,3,3,15,15,14,13,0,0,8,8,8,8,7,7,7,7,6,6,3,15,15,14,0,0,0,8,8,8,8,7,7,7,7,7,7,3,15,14,14,0,0,0,1,1,1,8,7,7,2,2,3,3,3,15,14,14,14,0,0,1,1,1,8,7,7,2,2,3,3,3,15,14,14,14,0,0,1,1,1,1,7,7,2,2,2,2,3,15,14,14,14,0,0,0,0,1,1,7,7,2,2,2,2,3,15,15,14,14,0,0,0,0,2,2,2,2,2,3,3,3,3],[4,8,12,16,18,23,27,31,37,42,46,50,52,56,61,65,71,75,80,84,86,90,94,99,105,109,113,118,120,124,128,132,139,143,147,151,153,158,162,166,172,177,181,185,187,191,196,200,206,210,215,219,221,225,229,234,240,244,248,253,255,259,263,267,274,278,282,286]],[[3,3,6,6,6,6,6,6,6,6,6,6,6,6,14,14,14,3,3,6,5,5,6,6,6,6,7,6,6,6,6,13,13,14,3,3,3,3,5,5,8,7,7,7,7,7,13,13,13,13,14,3,3,3,3,3,5,8,8,7,7,7,7,13,13,13,13,14,3,3,3,4,3,5,8,8,8,8,8,8,13,13,13,13,14,2,3,3,4,5,5,8,8,8,8,8,8,13,13,13,13,14,2,4,4,4,5,5,5,8,8,8,9,12,12,12,12,13,14,2,4,4,5,5,5,5,9,9,9,9,12,12,12,12,13,14,2,2,4,4,9,9,9,9,12,12,12,12,12,12,12,12,14,2,2,4,4,9,9,9,9,12,12,12,12,12,12,15,15,14,2,2,2,2,2,9,9,9,11,11,11,11,11,12,15,14,14,2,2,2,2,2,9,9,9,11,11,11,11,12,12,15,15,15,2,2,2,2,2,9,9,9,10,10,11,11,16,16,15,15,15,2,2,1,0,0,0,0,9,10,10,11,16,16,16,15,15,16,1,1,1,0,0,0,0,10,10,10,10,16,16,16,15,15,16,1,1,1,0,0,0,0,10,10,10,10,16,16,16,16,16,16,1,1,0,0,0,0,0,10,10,10,10,16,16,16,16,16,16],[2,6,11,15,17,21,26,30,36,41,45,49,51,56,60,64,71,75,79,83,86,90,94,98,105,109,113,118,120,124,128,133,139,143,148,152,154,158,163,167,173,178,182,186,188,193,197,201,208,212,216,220,223,227,231,235,238,242,246,250,257,261,265,270,272,276,280,285]],[[5,5,5,5,5,5,5,5,5,6,6,6,6,8,8,8,8,5,5,5,5,13,13,13,13,5,5,6,6,6,7,8,8,8,4,4,4,5,13,13,13,14,14,14,6,7,7,7,7,8,8,4,4,4,5,13,13,13,14,14,14,6,7,7,7,7,8,8,4,4,4,5,13,13,13,14,14,14,6,7,7,7,8,8,8,4,4,12,12,12,13,13,14,14,14,7,7,7,7,8,8,9,4,4,12,12,13,13,13,14,14,14,7,7,7,7,9,9,9,4,12,12,12,13,13,13,14,14,14,14,7,7,9,9,9,9,4,12,12,12,11,11,11,11,11,11,15,15,15,9,10,10,10,4,4,4,12,11,0,0,0,0,11,15,15,15,10,10,10,10,4,4,4,2,2,0,0,0,0,11,15,15,15,10,10,10,10,4,4,3,2,2,0,0,0,0,11,16,16,15,15,15,10,10,3,3,3,2,2,0,0,0,0,11,16,16,15,15,15,10,10,3,3,3,2,1,0,0,0,0,11,16,16,15,15,15,15,10,2,3,3,2,1,1,1,1,1,11,16,15,15,15,15,15,10,2,3,3,2,2,1,1,1,1,11,16,16,16,16,16,16,10,2,2,2,2,2,1,1,1,1,11,10,10,10,10,10,10,10],[2,6,10,14,21,25,29,33,35,40,44,48,54,59,63,67,69,73,78,82,88,92,97,101,103,107,111,116,122,126,130,135,137,141,145,149,156,160,164,168,170,175,179,183,189,194,198,202,204,208,213,217,223,227,232,236,238,242,246,251,257,261,265,270,272,276,280,284]],[[0,0,0,0,0,0,0,1,1,1,1,1,1,1,2,2,2,0,0,0,0,0,0,9,9,9,9,1,1,1,1,2,2,2,0,0,0,0,0,0,9,9,9,9,8,8,1,1,2,2,2,0,0,16,16,0,0,9,9,9,9,9,8,8,1,2,2,3,0,0,16,16,16,16,10,10,10,8,8,8,8,1,1,1,3,15,15,16,16,16,16,10,10,10,8,7,7,7,7,7,3,3,15,15,15,16,16,10,10,8,8,8,7,6,6,6,7,3,3,14,14,15,15,15,10,10,8,8,8,7,6,6,6,5,5,3,13,14,15,15,15,15,10,10,11,8,7,6,6,6,5,5,3,13,14,14,15,15,15,10,10,11,8,7,6,5,5,5,5,3,13,14,14,15,15,15,15,11,11,8,7,5,5,5,5,5,3,13,14,14,14,14,15,15,11,7,8,7,5,5,5,3,3,3,13,13,13,13,14,14,14,11,7,7,7,4,4,4,3,3,3,12,12,12,13,14,14,14,11,11,7,7,7,4,4,3,3,3,12,12,12,12,14,14,14,11,11,7,7,7,4,3,3,4,4,12,12,12,12,14,14,14,11,11,11,11,11,4,3,3,3,4,12,12,12,12,12,12,12,12,12,11,11,11,4,4,4,4,4],[3,8,12,16,18,23,27,31,38,42,46,50,53,57,61,65,68,72,76,80,87,91,95,100,102,106,110,115,121,125,130,134,136,140,145,149,155,160,164,168,170,175,179,183,190,194,198,202,205,209,213,217,224,228,232,237,239,243,247,252,258,262,267,271,273,277,282,286]],[[15,15,15,15,15,16,16,16,16,16,16,16,8,8,8,8,8,15,15,15,11,11,11,10,16,16,9,9,16,8,7,7,7,8,15,15,15,11,11,11,10,10,10,9,9,9,8,7,7,7,7,15,15,15,11,10,10,10,10,10,9,8,8,8,7,7,7,6,15,15,15,11,10,10,10,10,10,9,8,8,8,7,7,7,6,15,15,15,11,10,10,10,9,9,9,9,7,7,7,7,7,6,15,15,15,12,10,10,10,9,9,9,9,7,7,7,7,7,6,14,15,15,12,10,10,9,9,2,2,2,2,2,2,2,6,6,14,14,14,12,10,10,9,9,1,2,2,3,3,2,2,6,6,14,14,14,12,1,1,1,1,1,1,0,3,3,3,3,6,6,14,14,12,12,1,1,1,1,1,1,0,3,3,3,3,6,6,14,14,12,12,12,0,0,0,1,1,0,0,3,3,5,5,5,14,14,13,13,12,0,0,0,0,0,0,0,3,5,5,5,5,14,14,13,13,12,12,0,0,0,3,3,3,3,5,4,4,4,14,14,13,12,12,12,0,0,0,3,4,4,4,5,4,5,4,13,13,13,12,12,12,13,3,3,3,4,4,4,5,5,5,4,13,13,13,13,13,13,13,4,4,4,4,4,4,4,4,4,4],[1,5,9,13,20,24,28,33,35,39,43,48,54,58,63,67,69,73,78,82,88,93,97,101,103,108,112,116,123,127,131,135,138,142,146,150,153,157,161,165,172,176,180,185,187,191,195,200,206,210,215,219,221,225,230,234,240,245,249,253,255,260,264,268,275,279,283,287]],[[16,16,16,16,16,16,16,16,16,0,0,0,1,1,1,1,1,16,16,16,16,16,16,16,0,0,0,5,4,4,1,1,1,1,15,16,16,16,16,16,16,0,0,5,5,4,4,1,1,2,2,15,16,16,15,15,0,0,0,0,5,5,4,4,4,1,1,2,15,15,15,15,14,0,0,0,0,5,5,4,4,4,1,1,2,15,15,15,15,14,5,5,5,5,5,3,4,4,4,1,1,2,14,14,15,15,14,6,5,5,8,8,3,3,3,3,3,3,2,14,14,14,14,14,6,5,5,8,8,8,3,3,3,3,3,2,14,14,14,6,6,6,5,5,8,8,8,8,8,3,3,3,2,14,14,14,6,7,7,7,7,7,8,8,8,8,3,3,3,2,14,14,14,6,7,7,7,7,8,8,8,10,10,3,3,3,2,14,14,14,6,6,7,7,7,9,8,8,10,10,10,10,3,2,14,13,13,13,7,7,7,7,9,9,9,10,10,10,10,3,2,13,13,13,13,7,7,7,7,9,9,9,10,10,10,10,3,3,13,13,13,12,12,12,12,12,9,9,9,10,11,11,10,10,10,13,12,12,12,12,12,12,12,11,11,11,11,11,11,10,10,10,12,12,12,12,12,12,12,12,12,11,11,11,11,11,11,11,10],[0,4,9,13,19,24,28,32,34,39,43,47,54,58,62,66,69,73,77,81,88,92,96,101,103,107,111,116,122,126,131,135,137,141,146,150,156,161,165,169,171,176,180,184,191,195,199,203,206,210,214,218,221,225,229,233,240,244,248,253,255,259,263,268,274,278,283,287]],[[2,2,2,2,1,1,1,5,5,5,5,5,5,5,5,5,6,2,2,2,2,2,1,1,5,5,5,4,4,4,4,6,6,6,2,1,1,1,1,1,5,5,5,5,5,4,4,4,6,8,8,2,1,1,1,0,0,5,5,5,5,5,4,4,4,6,8,8,2,2,0,0,0,0,4,4,4,4,4,4,7,7,6,8,8,2,2,0,0,0,0,4,4,7,7,7,7,7,7,6,8,8,2,2,2,0,0,3,4,4,7,7,7,7,7,7,7,8,8,2,2,2,3,3,3,12,12,7,7,10,10,9,9,9,9,8,2,2,2,3,3,3,12,12,10,10,10,10,9,9,9,9,8,2,2,2,3,3,3,12,12,10,10,10,10,9,9,9,9,8,3,3,3,3,12,12,12,12,10,10,10,9,9,9,8,8,8,12,12,12,12,12,11,11,11,10,10,10,16,16,16,16,8,8,12,13,13,13,13,11,11,11,10,10,10,15,16,16,16,16,16,13,13,14,14,13,11,11,11,10,10,10,15,15,15,16,16,16,14,14,14,14,13,11,11,11,10,10,11,11,15,15,16,16,16,14,14,14,14,13,11,11,11,11,11,11,11,15,16,16,16,16,14,14,14,14,14,14,14,14,14,15,15,15,15,16,16,16,16],[4,8,12,16,18,23,27,31,37,42,46,50,52,56,61,65,71,75,80,84,86,90,94,99,105,109,113,118,120,124,128,132,139,143,147,151,153,158,162,166,172,177,181,185,187,191,196,200,206,210,215,219,221,225,229,234,240,244,248,253,255,259,263,267,274,278,282,286]],[[8,8,8,8,0,0,0,1,1,1,1,2,2,2,2,3,3,8,8,8,8,0,0,0,0,1,1,1,2,2,2,2,3,3,8,8,9,9,9,0,0,0,1,1,1,2,2,2,2,3,3,7,8,9,9,9,0,0,0,1,2,2,2,2,3,3,3,3,7,8,9,9,9,9,0,0,1,2,2,2,2,2,3,3,3,7,8,8,8,8,9,10,1,1,1,15,15,15,15,3,3,3,7,8,8,8,8,10,10,1,1,1,15,15,15,15,16,16,3,7,8,8,8,8,10,10,14,14,14,15,15,15,15,16,16,4,7,10,10,10,10,10,10,14,14,14,15,15,16,16,16,16,4,7,10,10,10,12,12,12,12,12,14,14,14,16,16,16,16,4,7,10,10,11,12,12,12,12,12,12,12,14,14,16,16,16,4,7,10,10,11,12,12,12,12,12,12,12,14,14,16,5,5,4,7,10,10,11,12,12,12,12,13,12,12,14,16,16,5,5,4,7,6,6,11,11,11,11,12,13,13,13,14,16,5,5,5,4,7,7,6,6,6,11,11,12,13,13,13,14,16,5,5,5,4,7,7,7,6,6,11,11,11,5,5,13,13,16,16,5,5,5,7,7,7,6,6,6,6,6,6,5,5,5,5,5,5,5,5],[2,6,10,15,17,21,25,30,36,40,45,49,51,55,60,64,70,75,79,83,85,90,94,98,105,109,113,117,120,124,128,132,139,143,147,152,154,158,162,167,173,177,182,186,188,192,197,201,207,212,216,220,222,227,231,235,242,246,250,254,257,261,265,269,272,276,280,284]],[[13,13,13,13,13,13,6,6,5,5,5,5,5,5,0,0,0,13,13,13,13,13,13,6,6,6,4,4,5,5,5,0,0,0,14,13,13,13,13,13,6,4,4,4,4,5,5,5,0,0,0,14,14,14,13,7,7,6,4,4,4,4,5,5,5,0,0,0,14,14,14,13,7,7,6,4,4,4,4,5,5,5,0,0,0,14,13,13,13,7,7,6,7,3,4,4,4,4,5,0,0,0,14,13,13,7,7,7,7,7,3,3,4,4,5,5,1,1,1,14,12,13,7,7,7,7,8,3,3,4,4,3,3,1,1,1,15,12,12,12,12,12,12,8,3,3,3,3,3,3,1,1,1,15,15,15,15,15,12,12,8,8,8,8,8,2,2,1,1,1,15,15,16,16,15,12,12,12,12,12,12,8,2,2,1,1,1,15,15,16,16,16,16,11,11,11,12,12,8,2,2,1,1,1,15,15,16,16,16,16,11,11,11,12,12,8,2,2,2,2,1,15,15,16,16,11,11,11,11,11,9,8,8,9,9,9,2,1,15,15,16,16,11,11,11,10,10,9,9,9,9,9,9,2,2,15,15,15,11,11,11,11,11,10,10,10,9,9,9,9,2,2,15,15,15,11,11,11,11,11,10,10,10,10,10,10,9,2,2],[1,6,10,14,21,25,29,33,36,40,44,48,51,55,59,63,70,74,78,83,85,89,93,98,104,108,113,117,119,123,128,132,138,143,147,151,153,158,162,166,173,177,181,185,188,192,196,200,207,211,215,220,222,226,230,235,241,245,250,254,256,260,265,269,275,280,284,288]],[[4,4,4,4,3,3,2,2,2,1,1,1,0,0,0,12,12,4,4,4,4,3,2,2,2,2,1,1,1,1,0,0,12,12,4,3,3,3,3,3,3,2,2,1,1,1,1,0,0,12,12,4,3,3,3,3,3,3,2,2,1,1,1,0,0,0,12,13,4,4,4,4,4,5,5,2,2,1,1,1,0,12,12,12,13,4,4,4,5,5,5,5,5,5,5,5,1,0,12,12,12,13,4,4,4,5,5,5,5,6,6,6,6,1,1,12,12,12,13,7,7,7,7,5,5,5,6,6,11,12,1,1,12,12,13,13,7,7,7,7,6,6,6,6,6,11,12,12,12,12,12,13,13,7,7,7,6,6,10,11,6,6,11,14,14,14,14,14,14,13,7,7,7,6,6,10,11,11,11,11,14,14,14,14,16,14,13,8,8,7,6,6,10,10,10,11,11,14,14,15,15,16,13,13,8,7,7,6,6,10,10,10,10,10,14,15,15,15,16,13,13,8,7,7,6,6,9,9,10,10,10,14,14,14,15,16,16,16,8,8,8,9,9,9,9,10,10,10,14,14,14,15,15,15,16,8,8,8,9,9,9,9,10,16,16,16,16,16,16,16,16,16,8,9,9,9,9,9,9,10,16,16,16,16,16,16,16,16,16],[0,4,8,12,19,23,27,31,38,42,46,50,52,57,61,65,71,76,80,84,86,90,95,99,105,109,114,118,120,124,128,133,139,143,147,152,154,158,162,166,173,177,181,185,187,192,196,200,206,211,215,219,221,225,230,234,240,244,249,253,255,259,263,268,274,278,282,287]],[[16,16,16,16,13,13,13,13,13,12,12,12,12,12,2,2,1,16,16,16,16,13,13,13,13,13,12,11,11,12,12,2,2,1,16,16,16,16,13,13,13,12,12,12,11,12,12,2,2,2,1,15,16,16,16,13,13,13,12,12,11,11,12,12,2,2,2,1,15,15,13,13,13,11,11,11,11,11,11,11,11,3,2,2,1,15,15,14,13,13,11,11,11,11,11,11,10,11,3,2,2,1,15,15,14,13,13,8,8,8,10,10,10,10,10,3,1,1,1,15,15,14,8,8,8,8,8,10,10,10,10,10,3,1,1,1,15,15,14,8,8,8,8,10,10,10,3,3,3,3,1,1,1,15,15,14,8,8,8,9,9,10,10,3,3,3,4,1,1,1,15,15,14,8,8,8,9,6,6,6,6,6,4,4,1,1,1,15,15,14,8,8,8,9,6,6,6,6,6,4,4,1,1,1,15,15,14,8,9,9,9,6,6,6,6,4,4,4,0,0,0,8,8,8,8,9,9,9,6,5,5,5,4,4,4,0,0,0,7,7,7,7,7,7,7,6,5,5,5,5,5,4,0,0,0,7,7,7,7,7,7,7,6,6,6,5,5,4,4,4,0,0,7,7,7,7,7,7,7,6,6,6,5,5,4,4,4,0,0],[1,5,9,14,20,24,28,33,35,39,43,47,54,58,62,66,68,73,77,81,87,92,96,100,102,106,111,115,121,125,130,134,136,140,144,149,155,159,163,168,170,174,178,182,189,193,197,201,208,212,216,220,222,227,231,235,241,246,250,254,256,260,265,269,275,279,284,288]],[[13,13,13,13,12,9,9,9,9,9,9,9,8,8,8,8,8,13,13,12,12,12,9,9,9,9,9,9,9,8,8,8,8,8,13,13,12,12,9,9,9,9,9,10,9,9,8,8,8,8,8,13,12,12,12,9,9,9,10,10,10,6,6,6,7,8,8,8,13,12,12,12,11,11,10,10,6,6,6,4,4,7,8,8,8,13,12,11,11,11,10,10,10,6,5,4,4,4,7,7,7,8,13,12,11,11,11,10,10,10,6,5,4,4,4,7,7,7,8,13,11,11,11,11,6,6,6,6,5,4,3,3,3,3,7,7,13,11,11,11,11,6,5,6,6,5,4,3,3,3,2,2,2,13,14,14,14,14,5,5,5,5,5,4,3,3,3,3,3,2,13,14,16,16,14,5,5,5,0,0,4,3,3,3,3,3,2,13,14,16,16,14,14,14,0,0,0,4,3,3,3,3,3,2,13,13,16,16,14,14,15,0,0,0,4,3,3,3,1,1,2,13,13,16,16,14,14,15,15,15,0,4,4,4,3,1,1,2,16,16,16,16,14,14,15,15,15,0,0,1,1,1,1,1,1,16,16,16,16,14,14,15,15,0,0,0,1,1,1,1,1,1,16,16,16,16,16,16,15,15,0,0,0,0,0,1,1,1,1],[0,4,8,13,19,23,28,32,34,38,43,47,53,58,62,66,68,73,77,81,88,92,96,100,103,107,111,115,122,126,130,135,137,141,145,150,156,160,165,169,171,175,180,184,190,195,199,203,205,210,214,218,225,229,233,237,240,244,248,252,255,259,263,267,274,278,282,287]],[[2,2,2,2,2,2,0,0,0,0,0,0,0,12,12,12,12,2,2,2,2,2,2,0,0,0,0,0,0,0,12,13,13,12,2,2,2,2,2,2,1,1,1,1,1,12,12,12,13,13,12,2,2,3,1,1,1,1,1,1,12,12,12,13,13,13,13,12,3,3,3,1,1,7,8,1,1,12,12,12,13,13,13,12,12,3,3,3,7,7,7,8,8,8,12,12,12,13,13,13,12,12,3,3,3,7,7,7,8,8,8,12,12,11,13,13,13,14,14,3,4,4,4,7,7,6,6,8,8,8,11,13,13,13,14,14,4,4,4,4,7,6,6,6,8,8,9,11,13,14,14,14,14,4,4,4,7,7,6,6,6,9,9,9,11,13,14,14,14,14,4,4,4,7,7,7,6,6,9,9,9,11,16,16,14,14,14,4,4,4,7,7,6,6,6,9,9,9,11,16,16,16,16,14,4,4,4,7,7,5,9,9,9,9,10,11,16,16,16,16,15,4,4,5,7,7,5,9,9,9,9,10,16,16,16,16,16,15,4,4,5,5,5,5,9,10,10,10,10,16,16,16,16,16,15,5,5,5,5,5,10,10,10,10,10,10,16,16,16,16,16,15,5,5,5,5,5,10,10,10,10,10,10,15,15,15,15,15,15],[1,6,10,14,21,25,29,33,36,40,44,48,51,55,59,63,70,74,78,83,85,89,93,98,104,108,113,117,119,123,128,132,138,143,147,151,153,158,162,166,173,177,181,185,188,192,196,200,207,211,215,220,222,226,230,235,241,245,250,254,256,260,265,269,275,280,284,288]],[[2,2,2,2,2,2,2,3,3,4,4,4,4,4,4,4,4,2,2,2,0,0,0,2,3,3,4,4,4,4,4,4,4,5,2,2,0,0,0,0,2,3,3,4,7,6,6,6,5,5,5,2,2,0,0,0,0,2,3,3,3,7,7,7,6,5,5,5,2,1,1,0,0,0,3,3,15,15,15,7,7,6,5,5,5,2,2,1,0,15,15,15,15,15,15,15,7,7,6,5,5,5,1,1,1,0,15,15,15,15,15,15,14,14,7,6,6,6,5,1,1,1,0,16,16,15,15,15,15,15,14,7,5,5,5,5,1,1,0,0,16,16,16,14,14,14,14,14,7,5,5,5,5,1,1,16,16,16,14,14,14,11,11,14,14,7,7,7,7,7,16,16,16,14,14,14,11,11,11,11,9,9,9,9,9,9,7,16,14,14,14,14,14,11,11,11,11,10,10,9,9,9,9,7,16,14,14,13,11,11,11,11,11,11,10,10,10,10,9,7,7,16,16,13,13,11,11,12,12,12,10,10,10,10,10,9,7,7,13,13,13,12,12,12,12,12,12,10,10,10,10,10,8,7,7,13,13,13,13,12,12,12,12,10,10,10,10,8,8,8,7,8,13,13,13,13,12,12,12,12,10,10,10,10,8,8,8,8,8],[3,7,11,16,18,22,26,30,37,41,45,49,51,56,60,64,70,75,79,83,85,89,94,98,104,108,113,117,119,123,127,132,138,142,146,151,153,157,161,165,172,176,180,184,191,195,199,203,205,210,214,218,224,229,233,237,239,243,248,252,258,262,267,271,273,277,281,286]],[[14,14,14,14,14,15,15,4,4,4,4,3,3,3,3,2,2,14,14,14,14,14,15,15,4,4,4,4,3,3,3,3,2,2,12,12,14,14,14,15,15,4,4,4,3,3,3,2,2,2,2,12,12,13,13,14,14,15,4,4,3,3,3,3,2,2,2,2,12,12,12,13,15,15,15,4,4,3,3,3,3,3,2,2,2,12,12,12,13,15,16,16,4,5,5,5,6,1,1,1,1,2,12,12,12,13,15,16,16,4,5,6,6,6,1,1,1,2,2,11,12,12,13,15,15,16,5,5,6,6,6,6,6,1,0,0,11,12,12,13,16,16,16,5,5,5,6,6,6,6,1,0,0,11,12,12,13,16,16,16,5,5,5,6,6,6,6,1,0,0,11,12,12,13,16,7,7,7,6,6,6,6,6,6,1,0,0,11,11,11,16,16,7,7,7,7,7,8,8,6,6,0,0,0,11,11,11,16,16,16,7,7,8,8,8,8,0,0,0,9,9,11,16,16,16,16,16,8,8,8,8,8,0,0,0,0,9,9,11,11,10,10,16,16,8,8,8,8,8,0,0,0,0,9,9,11,11,11,10,10,10,8,8,10,10,8,8,8,8,8,9,9,11,11,11,10,10,10,10,10,10,9,9,9,9,9,9,9,9],[0,4,8,13,19,23,27,32,34,38,42,46,53,57,61,65,72,76,80,84,86,91,95,99,105,110,114,118,120,124,129,133,139,143,148,152,154,158,162,167,173,177,181,186,188,192,196,200,207,211,215,219,221,226,230,234,240,245,249,253,255,259,264,268,274,278,283,287]],[[13,13,13,13,13,12,12,12,11,11,10,10,10,10,10,10,10,13,13,13,13,13,12,11,12,11,11,10,10,10,10,10,10,10,13,13,13,13,13,12,11,11,11,11,10,10,10,9,9,9,9,13,13,13,16,13,12,12,11,11,11,11,11,9,9,9,9,9,13,13,16,16,13,13,12,11,11,11,11,11,8,8,8,8,9,13,13,16,7,7,7,8,8,11,11,11,11,8,2,2,8,9,14,16,16,7,7,7,8,8,8,8,8,8,8,2,2,8,8,14,16,16,16,7,7,8,1,1,1,1,1,2,2,2,2,2,14,16,16,16,7,7,7,1,1,1,1,2,2,2,2,2,2,14,15,16,16,7,1,1,1,1,1,1,2,2,2,2,2,2,14,15,16,16,6,1,1,1,1,1,0,0,2,2,3,3,2,14,15,15,6,6,1,1,6,6,0,0,0,3,3,3,3,2,14,15,15,6,6,6,6,6,6,6,0,0,3,4,4,3,2,14,15,15,15,6,6,6,5,5,6,0,0,3,4,4,4,4,15,15,15,15,6,6,6,5,5,5,0,0,3,4,4,4,4,15,15,15,15,5,5,5,5,5,5,0,0,3,3,3,3,4,15,15,15,15,5,5,5,5,4,4,4,4,4,4,4,4,4],[1,5,9,14,20,24,29,33,35,39,44,48,54,59,63,67,69,74,78,82,89,93,97,101,104,108,112,116,119,123,127,131,138,142,146,151,153,157,161,166,172,176,181,185,187,191,196,200,206,211,215,219,221,226,230,234,241,245,249,253,256,260,264,268,275,279,283,288]],[[6,6,6,6,6,6,6,5,5,5,5,4,4,4,4,4,4,6,6,15,15,15,15,6,5,5,5,5,4,4,4,4,4,4,6,6,15,15,15,15,6,6,5,5,5,5,5,4,4,4,4,6,15,15,15,15,15,13,13,13,13,12,12,12,12,3,4,4,6,15,15,14,13,13,13,13,13,13,12,12,12,12,3,4,4,6,6,15,14,13,13,13,13,13,13,12,12,3,3,3,4,4,7,7,15,14,13,13,13,13,12,12,12,12,3,3,3,3,3,7,7,15,14,14,14,14,13,12,12,11,11,11,11,11,11,3,7,7,15,14,14,15,15,16,16,16,11,11,11,11,11,11,2,7,7,15,15,15,15,7,7,16,16,16,16,11,11,11,2,2,0,7,7,7,7,7,7,8,16,16,16,11,11,11,11,2,2,0,7,7,7,7,8,8,8,16,16,16,10,10,10,10,2,2,0,7,7,7,7,8,8,8,16,16,16,10,10,10,10,2,2,0,0,0,8,8,8,9,9,9,16,16,10,10,10,2,2,2,0,0,0,8,9,9,9,9,9,16,16,9,10,10,2,2,1,0,1,1,8,9,9,9,9,9,9,9,9,10,10,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],[0,4,8,12,19,23,27,31,38,42,46,50,52,57,61,65,71,76,80,84,86,90,95,99,105,109,114,118,120,124,128,133,139,143,147,152,154,158,162,166,173,177,181,185,187,192,196,200,206,211,215,219,221,225,230,234,240,244,249,253,255,259,263,268,274,278,282,287]],[[8,8,8,8,14,14,14,14,14,14,14,12,12,12,12,12,12,8,8,8,8,14,14,14,14,13,14,14,12,13,12,12,12,12,8,9,9,8,8,14,14,14,13,13,13,13,13,12,12,12,12,8,9,8,8,8,14,15,15,13,13,15,15,12,12,12,3,3,8,9,9,9,16,15,15,15,15,15,15,15,12,12,12,3,3,7,9,9,9,16,15,15,15,15,15,15,15,12,2,2,3,3,7,9,9,9,16,15,15,15,11,11,12,12,12,2,3,3,3,7,9,9,16,16,16,16,15,11,11,11,11,2,2,3,3,3,7,9,9,16,16,16,16,16,11,11,11,11,2,2,3,3,3,7,9,11,11,11,11,11,11,11,1,1,1,1,2,3,3,3,7,9,10,10,11,11,11,0,0,1,1,1,1,2,3,3,3,7,10,10,10,11,11,11,0,0,1,1,1,1,2,2,3,3,7,10,10,10,10,0,0,0,0,1,1,1,1,1,1,3,4,7,10,10,10,10,0,0,0,0,0,0,1,4,4,4,4,4,7,7,7,7,7,7,6,6,6,5,4,4,4,5,5,5,5,7,7,7,6,6,6,6,6,6,5,4,5,5,5,5,5,5,7,7,7,6,6,6,6,6,6,5,5,5,5,5,5,5,5],[2,6,10,14,17,21,25,29,36,40,44,49,51,55,59,64,70,74,79,83,85,89,94,98,104,109,113,117,119,124,128,132,139,143,147,151,154,158,162,166,173,177,181,186,188,192,196,201,207,211,216,220,222,226,231,235,241,246,250,254,256,261,265,269,276,280,284,288]],[[0,0,0,0,0,0,14,14,14,14,15,15,15,15,15,15,15,0,0,0,0,0,0,14,14,14,14,15,15,15,16,16,15,15,0,1,1,1,1,1,2,2,14,14,14,14,14,16,16,15,15,0,1,1,1,1,1,1,2,13,13,13,13,13,16,16,16,16,0,1,1,1,1,1,1,2,2,2,13,13,13,16,16,16,16,0,0,0,2,2,2,2,2,2,2,13,13,13,13,13,13,16,0,0,0,2,2,2,3,3,4,4,13,13,9,10,13,13,16,0,0,0,2,2,3,3,4,4,4,9,9,9,10,13,16,16,0,4,4,3,3,3,4,4,4,4,9,9,9,10,13,12,12,5,4,4,3,3,3,4,4,4,9,9,11,11,10,13,12,12,5,5,4,4,4,4,4,4,4,9,9,11,11,10,10,10,12,5,5,6,6,6,7,7,7,9,9,9,11,11,10,10,11,12,5,5,6,6,6,7,7,7,9,9,9,11,11,11,11,11,12,5,5,6,6,6,7,7,7,9,9,9,11,11,11,12,12,12,5,6,6,6,6,7,7,7,8,8,8,11,12,12,12,12,12,5,6,7,7,7,7,7,7,8,8,8,11,12,12,12,12,12,5,6,7,7,7,7,8,8,8,8,8,11,11,12,12,12,12],[4,8,12,16,18,23,27,31,37,42,46,50,52,56,61,65,71,75,80,84,86,90,94,99,105,109,113,118,120,124,128,132,139,143,147,151,153,158,162,166,172,177,181,185,187,191,196,200,206,210,215,219,221,225,229,234,240,244,248,253,255,259,263,267,274,278,282,286]],[[4,4,4,4,4,4,4,4,4,3,3,3,3,3,3,3,2,4,0,0,0,0,1,1,4,4,3,2,2,2,2,2,2,2,4,0,0,0,0,0,1,4,4,3,2,2,2,2,2,7,7,4,0,0,0,0,0,1,1,4,3,1,1,1,1,2,7,8,4,0,0,6,6,6,1,1,1,1,1,1,1,1,2,7,8,4,5,5,6,6,6,1,1,1,1,1,1,1,2,2,7,8,4,4,5,6,7,7,7,7,7,7,7,7,7,7,7,7,8,4,4,5,6,6,6,5,5,7,7,7,7,8,8,8,8,8,5,5,5,6,6,5,5,5,9,9,9,9,8,8,9,16,16,5,5,5,5,5,5,10,10,9,9,9,9,9,9,9,16,16,5,5,11,11,11,11,10,10,10,10,9,9,9,16,16,16,16,11,11,11,12,12,11,10,15,15,10,10,15,15,16,16,16,16,11,11,12,12,12,13,13,15,15,15,15,15,15,15,16,16,16,11,11,12,13,13,13,13,15,14,14,15,15,15,15,16,16,16,11,12,12,13,13,13,13,15,14,14,16,16,16,16,16,16,16,11,12,12,13,13,13,13,15,15,14,14,14,14,14,14,14,14,12,12,12,13,13,13,13,13,13,13,13,14,14,14,14,14,14],[3,7,11,15,18,22,26,30,37,41,45,50,52,56,60,65,71,75,80,84,86,90,95,99,105,110,114,118,120,125,129,133,140,144,148,152,155,159,163,167,170,174,178,182,189,193,197,202,204,208,212,217,223,227,232,236,238,242,247,251,257,262,266,270,272,277,281,285]],[[11,11,11,12,16,16,14,14,14,14,14,14,14,14,14,2,2,11,11,11,12,16,16,14,14,14,14,14,14,14,14,14,2,1,11,11,11,12,16,16,16,16,16,15,14,14,14,2,2,2,1,11,11,11,12,16,16,16,16,16,15,15,15,13,2,1,1,1,10,10,11,12,16,16,16,16,16,15,15,15,13,2,1,1,1,10,10,11,12,12,12,12,12,13,13,15,15,13,2,1,1,1,10,10,12,12,12,5,4,4,4,13,13,13,13,2,1,1,1,10,10,12,12,12,5,4,4,4,13,13,13,13,3,3,3,1,10,5,5,5,5,5,4,4,4,13,13,13,13,3,3,3,1,10,5,5,5,5,5,5,5,4,13,13,13,13,3,3,3,1,10,5,5,5,5,5,5,5,4,13,13,13,13,3,1,1,1,10,9,9,9,9,6,6,5,3,3,3,3,3,3,0,1,1,10,9,9,9,9,6,6,5,3,3,6,7,7,7,0,1,1,10,9,9,9,9,6,6,6,6,6,6,7,7,7,0,0,0,10,10,9,9,9,8,8,6,6,7,7,7,7,7,7,0,0,10,10,10,8,8,8,8,8,8,7,7,7,7,7,7,0,0,10,10,10,8,8,8,8,8,8,8,8,8,7,7,0,0,0],[1,5,9,13,20,24,28,32,34,39,43,47,53,58,62,66,68,72,77,81,87,91,96,100,102,106,110,115,121,125,129,134,136,140,144,148,155,159,163,167,174,178,182,186,188,193,197,201,207,212,216,220,222,226,231,235,241,245,250,254,256,260,264,269,275,279,283,288]],[[8,8,7,7,6,6,6,6,6,6,5,5,5,5,5,5,5,8,8,7,7,6,3,3,3,3,3,3,3,5,5,4,4,5,8,7,7,7,6,3,3,3,3,3,4,3,4,4,4,4,5,8,7,7,7,6,6,6,3,3,3,4,4,4,4,4,4,4,8,7,6,6,6,6,6,9,9,3,3,3,3,3,2,2,2,8,7,6,6,6,6,6,9,9,11,11,11,11,3,2,2,2,8,8,9,9,9,9,9,9,9,11,11,11,11,3,2,2,2,8,8,9,9,9,9,10,9,9,11,11,11,11,2,2,0,2,8,8,8,9,10,10,10,10,10,11,12,12,12,0,0,0,2,8,8,8,8,10,10,10,10,10,10,12,12,12,0,0,0,2,8,8,8,8,10,10,10,10,16,16,16,16,12,0,2,2,2,8,8,14,14,10,10,10,10,16,16,16,16,12,0,2,1,1,14,14,14,14,14,15,10,10,16,16,16,15,12,0,2,2,1,14,13,13,13,13,15,15,15,16,16,15,15,12,1,1,1,1,14,13,13,13,13,13,15,15,16,16,15,15,12,1,1,1,1,13,13,13,12,12,13,15,15,15,15,15,15,12,1,1,1,1,13,13,13,12,12,12,12,12,12,12,12,12,12,1,1,1,1],[2,6,10,14,21,25,29,33,35,40,44,48,54,59,63,67,69,73,78,82,88,92,97,101,103,107,111,116,122,126,130,135,137,141,145,149,156,160,164,168,170,175,179,183,189,194,198,202,204,208,213,217,223,227,232,236,238,242,246,251,257,261,265,270,272,276,280,284]],[[7,8,8,8,8,8,8,9,11,11,11,11,11,11,11,12,12,7,8,8,8,8,9,9,9,11,11,11,11,11,11,3,3,12,7,8,8,8,8,9,10,10,10,10,11,11,11,11,3,3,12,7,7,7,7,7,9,10,9,10,10,10,10,11,11,3,3,12,7,7,7,7,7,9,9,9,10,10,10,10,4,4,3,3,12,7,7,7,7,6,5,5,10,10,10,10,4,4,3,3,3,12,6,6,6,7,6,5,5,10,10,10,10,4,4,3,3,3,12,6,7,7,7,6,5,5,5,5,5,4,4,4,3,3,3,12,6,7,7,7,6,6,0,0,5,5,4,4,4,3,3,3,13,6,6,6,6,6,6,0,0,5,5,4,4,4,2,2,2,13,16,16,16,16,6,6,0,0,0,5,5,4,4,2,2,2,13,16,16,16,16,15,15,0,0,0,1,1,1,1,2,2,2,13,16,16,16,16,15,15,0,0,1,1,1,1,1,2,2,2,13,16,16,16,16,15,15,14,14,1,1,1,1,1,2,13,13,13,14,14,15,15,15,15,14,14,1,1,1,1,1,13,13,13,13,14,14,14,14,14,15,14,14,1,1,1,13,13,13,13,13,13,14,14,14,14,14,14,14,14,14,14,13,13,13,13,13,13,13],[1,5,9,13,20,24,28,33,35,39,43,48,54,58,63,67,69,73,78,82,88,93,97,101,103,108,112,116,123,127,131,135,138,142,146,150,153,157,161,165,172,176,180,185,187,191,195,200,206,210,215,219,221,225,230,234,240,245,249,253,255,260,264,268,275,279,283,287]],[[1,1,1,1,1,1,2,2,12,12,12,12,12,13,13,13,13,1,1,1,0,1,1,2,2,11,11,12,12,12,12,12,16,13,1,1,1,0,1,1,2,2,11,11,12,12,12,12,12,16,13,0,0,1,0,1,1,2,2,11,11,11,11,11,11,11,16,13,0,0,1,0,1,1,2,2,9,9,10,10,10,10,11,16,13,0,0,0,0,1,1,2,2,9,9,10,10,10,16,16,16,13,0,0,0,0,2,2,2,9,9,9,9,10,10,16,16,16,14,4,4,4,3,2,2,2,9,9,9,10,10,10,16,16,16,14,4,4,4,3,3,3,3,3,9,9,10,10,10,16,16,16,14,4,4,4,4,4,3,3,3,9,9,10,10,16,16,16,16,14,4,4,4,4,4,3,9,9,9,9,8,8,16,16,16,15,14,5,4,4,4,5,5,9,8,8,8,8,8,8,16,16,15,14,5,5,5,5,5,5,8,8,8,8,8,8,8,15,15,15,14,5,5,5,5,5,5,7,7,7,8,8,8,15,15,15,15,14,6,6,5,5,5,5,7,7,7,8,8,8,15,14,14,14,14,6,6,6,5,5,5,7,7,7,7,15,15,15,14,14,14,14,6,6,6,6,6,6,7,7,7,7,14,14,14,14,14,14,14],[2,6,10,14,21,25,29,33,35,40,44,48,54,59,63,67,69,73,78,82,88,92,97,101,103,107,111,116,122,126,130,135,137,141,145,149,156,160,164,168,170,175,179,183,189,194,198,202,204,208,213,217,223,227,232,236,238,242,246,251,257,261,265,270,272,276,280,284]],[[7,7,7,7,4,4,4,4,4,4,4,4,3,3,3,3,3,7,6,6,7,4,4,4,4,4,4,4,4,0,0,0,0,3,7,6,6,6,4,4,4,4,4,4,4,4,0,0,0,0,3,7,6,5,5,5,5,5,8,8,1,0,0,0,0,0,0,3,7,6,5,5,5,5,5,8,8,1,0,0,0,0,0,0,3,7,6,5,5,5,5,5,8,8,1,1,1,1,1,0,0,3,7,5,5,5,5,5,5,8,8,8,2,1,1,1,2,2,3,7,7,7,7,7,7,7,7,8,8,2,2,2,2,2,2,2,15,15,15,7,7,9,9,8,8,9,9,2,2,2,2,2,2,15,15,15,7,7,9,9,9,9,9,9,9,9,9,9,2,2,15,15,15,15,14,14,14,9,9,9,10,10,10,9,9,11,11,15,14,14,15,14,14,14,9,9,9,10,10,10,9,9,11,11,16,14,14,14,14,14,13,13,13,10,10,10,10,9,9,11,11,16,16,16,14,14,13,13,13,13,10,10,10,10,10,11,11,11,16,16,16,16,13,13,13,13,12,10,10,12,12,12,11,11,11,16,16,16,16,13,13,13,12,12,12,12,12,12,12,12,11,11,16,16,16,16,16,16,16,12,12,12,12,12,12,12,12,11,11],[3,8,12,16,18,22,27,31,37,41,46,50,52,56,60,65,71,75,79,84,86,90,94,98,105,109,113,117,119,124,128,132,138,143,147,151,153,157,162,166,172,176,181,185,187,191,195,200,206,210,214,219,221,225,229,233,240,244,248,252,259,263,267,271,273,278,282,286]],[[11,11,11,11,11,11,11,11,11,9,9,9,9,9,9,9,9,11,13,13,13,10,10,10,11,11,9,7,7,9,9,8,8,9,11,13,13,13,10,10,10,11,11,9,7,7,8,8,8,8,8,11,13,13,14,14,14,10,11,11,9,6,7,7,8,8,8,8,11,13,13,14,14,14,10,10,9,9,6,7,7,7,7,7,7,11,11,13,14,14,14,10,10,9,6,6,7,7,7,7,7,7,12,12,13,14,14,14,10,9,9,6,6,6,6,6,6,7,7,12,12,13,14,15,15,16,16,16,16,16,16,16,6,6,7,7,12,12,12,14,15,15,16,16,16,16,16,16,16,6,6,7,7,12,12,12,14,15,15,1,1,16,16,16,16,5,5,6,5,5,12,12,12,14,15,1,1,1,1,1,5,5,5,5,5,5,5,12,12,12,14,15,1,2,2,2,2,5,5,5,5,5,4,4,14,14,14,14,15,1,2,2,5,5,5,4,4,4,4,4,4,14,14,14,15,15,0,0,2,5,5,5,4,3,3,3,3,4,14,15,15,15,0,0,0,2,2,2,3,3,3,3,3,3,3,15,15,15,0,0,0,0,0,0,2,2,3,3,3,3,3,3,15,15,15,0,0,0,0,0,0,2,2,3,3,3,3,3,3],[3,8,12,16,18,23,27,31,38,42,46,50,53,57,61,65,68,72,76,80,87,91,95,100,102,106,110,115,121,125,130,134,136,140,145,149,155,160,164,168,170,175,179,183,190,194,198,202,205,209,213,217,224,228,232,237,239,243,247,252,258,262,267,271,273,277,282,286]],[[8,8,15,16,16,16,16,16,16,15,15,14,14,14,14,14,14,8,9,15,15,15,16,16,16,16,15,12,12,14,14,14,14,14,8,9,15,15,15,15,15,16,16,15,12,12,14,14,14,14,14,8,9,15,15,9,9,15,16,16,15,12,12,12,12,13,13,13,8,9,9,9,9,10,15,15,15,15,12,12,12,12,13,13,13,8,10,10,10,10,10,11,11,12,12,12,12,12,12,12,12,13,8,10,10,10,10,10,11,11,11,12,12,7,7,7,7,12,13,8,8,10,10,10,10,11,11,11,11,11,7,7,7,7,12,13,8,8,10,10,10,10,10,10,11,11,11,7,6,6,6,12,13,8,8,8,8,10,10,8,8,7,7,7,7,6,6,6,6,6,0,0,0,8,8,8,8,8,7,7,6,6,6,6,6,6,6,0,0,0,0,0,2,2,8,7,7,6,6,6,6,6,5,4,1,1,0,0,0,2,2,2,5,6,6,5,5,5,5,5,4,1,0,0,0,0,2,2,2,5,5,5,5,3,3,3,4,4,1,1,1,1,2,2,2,3,3,3,3,3,3,3,3,4,4,1,1,1,1,2,2,2,3,4,4,3,3,3,3,4,4,4,1,2,2,2,2,2,3,3,4,4,4,4,4,4,4,4,4],[3,7,11,15,18,22,26,30,37,41,45,50,52,56,60,65,71,75,80,84,86,90,95,99,105,110,114,118,120,125,129,133,140,144,148,152,155,159,163,167,170,174,178,182,189,193,197,202,204,208,212,217,223,227,232,236,238,242,247,251,257,262,266,270,272,277,281,285]],[[7,7,7,7,7,7,7,7,7,7,7,7,6,6,6,6,6,7,7,7,8,8,8,8,8,7,7,12,12,6,6,5,5,6,16,8,8,8,8,8,8,9,7,7,12,12,6,6,4,5,6,16,8,8,8,8,8,8,9,7,7,12,12,4,4,4,5,5,16,10,10,10,10,8,8,9,12,12,12,13,4,4,4,5,5,16,10,10,10,10,9,9,9,12,12,12,13,3,3,4,5,5,16,10,10,10,10,9,12,12,12,12,12,13,3,4,4,5,5,16,16,10,10,10,9,12,12,13,13,13,13,3,4,4,5,5,16,16,10,10,10,12,12,12,13,13,13,3,3,4,4,5,5,16,16,16,11,11,12,12,11,13,13,13,3,3,4,4,4,4,16,16,16,11,11,11,11,11,14,14,13,3,3,4,4,4,4,16,16,16,11,11,11,14,14,14,14,14,3,3,3,2,2,2,16,16,15,11,11,11,14,14,14,0,0,1,1,2,2,2,2,15,15,15,11,11,14,14,14,14,0,0,1,1,2,2,2,2,15,15,15,15,15,14,0,0,0,0,0,0,1,2,2,2,2,14,14,14,14,15,14,0,0,1,0,0,0,1,2,2,2,2,14,14,14,14,14,14,0,0,1,1,1,1,1,2,2,2,2],[3,8,12,16,18,22,27,31,37,41,46,50,52,56,60,65,71,75,79,84,86,90,94,98,105,109,113,117,119,124,128,132,138,143,147,151,153,157,162,166,172,176,181,185,187,191,195,200,206,210,214,219,221,225,229,233,240,244,248,252,259,263,267,271,273,278,282,286]],[[4,4,4,4,4,4,4,4,4,6,6,6,6,6,6,6,6,4,4,4,4,0,0,4,4,4,5,8,8,6,6,7,7,6,3,3,3,3,0,0,4,4,4,5,8,8,6,6,7,7,6,3,3,3,3,3,0,4,4,4,5,8,8,7,7,7,7,6,3,3,3,3,3,0,4,5,5,5,8,8,8,8,8,7,6,2,3,3,3,3,0,0,0,5,5,8,8,8,8,8,7,6,2,3,3,3,3,0,0,0,8,8,8,8,8,8,8,7,6,2,1,1,1,1,0,0,0,8,9,9,8,8,9,9,7,6,2,1,1,1,1,1,15,15,8,8,9,9,9,9,9,6,6,2,1,1,1,1,1,15,16,16,16,9,9,10,10,9,9,9,2,1,1,1,15,15,15,16,16,16,10,10,10,10,9,9,9,2,1,15,15,15,16,16,16,16,16,10,10,10,10,10,11,11,2,2,15,14,16,16,16,16,16,13,13,12,12,12,10,10,11,14,14,14,14,14,14,16,16,16,13,12,12,12,12,12,11,11,14,14,14,14,14,14,13,13,13,13,12,12,12,12,12,11,11,14,14,14,14,14,14,13,13,13,11,11,12,12,12,11,11,11,14,14,14,14,14,13,13,13,13,11,11,11,11,11,11,11,11],[3,7,12,16,18,22,26,31,37,41,45,50,52,56,60,64,71,75,79,83,85,90,94,98,104,109,113,117,119,123,128,132,138,142,147,151,153,157,161,166,172,176,180,185,187,191,195,199,206,210,214,218,225,229,233,237,239,244,248,252,258,263,267,271,273,277,282,286]]]};
const sevenKeys=['solution_bottles','compass_turn','zero_rows','barter_chain','fuel_route','symmetry_sum','gem_regions'];
function sevenCount(s,values,normal){return s===0?normal:values[fourBand(s)];}
function sevenBottleConfig(s){return [sevenCount(s,[2,3,4,5,6,7,8],3),s>0&&s<=20?3:4,sevenCount(s,[24,24,24,30,36,40,50],24)];}
function sevenBottleAnswer(n){const count=n[1],colors=n[2],v=Array(colors).fill(0);for(let i=0;i<count;i++){const start=4+i*(colors+1),sign=n[start]===1?1:-1;for(let j=0;j<colors;j++)v[j]+=sign*n[start+j+1];}return v;}
function sevenBottle(s=0){const [count,colors,cap]=sevenBottleConfig(s);for(let tries=0;tries<3000;tries++){
 const total=Array(colors).fill(0),data=[],seen=new Set();let valid=true;
 for(let i=0;i<count;i++){
  const sign=i===0?1:(fourRand(0,99)<35&&total.some(x=>x>0)?-1:1),v=Array(colors).fill(0),room=sign===1?cap-total.reduce((a,b)=>a+b,0):total.reduce((a,b)=>a+b,0);
  if(room<1){valid=false;break;}const fill=fourRand(1,Math.min(12,room));
  for(let j=0;j<fill;j++){const ids=Array.from({length:colors},(_,c)=>c).filter(c=>sign===1||v[c]<total[c]);if(!ids.length){valid=false;break;}const id=ids[fourRand(0,ids.length-1)];v[id]++;seen.add(id);}
  if(!valid)break;for(let j=0;j<colors;j++)total[j]+=sign*v[j];data.push(sign===1?1:0,...v);
 }
 if(valid&&seen.size===colors&&total.reduce((a,b)=>a+b,0)>=8&&total.reduce((a,b)=>a+b,0)<=cap&&(!data.filter((_,i)=>i%(colors+1)===0).every(v=>v===1)||count===2)&&data.filter((_,i)=>i%(colors+1)===0).some(v=>v===1))return fourPuzzle('solution_bottles',s,colors,[count,colors,cap,...data]);
 }
 // Sınırlı deneme sonrası kesin geçerli, değişken renk sıralı yapıcı yedek.
 const permutation=shuffled(Array.from({length:colors},(_,i)=>i)),data=[];const first=Array(colors).fill(0);first[permutation[0]]=8;for(let j=1;j<colors;j++)first[permutation[j]]=1;data.push(1,...first);for(let i=1;i<count;i++){const v=Array(colors).fill(0);v[permutation[0]]=1;data.push(i%2?0:1,...v);}return fourPuzzle('solution_bottles',s,colors,[count,colors,cap,...data]);
}
function sevenAngles(s){const bases=s>60?[10,15,20,30,45,60,90]:[30,45,60,90];return [...new Set(bases.flatMap(b=>Array.from({length:Math.floor(360/b)},(_,i)=>(i+1)*b)))];}
function sevenCompassAnswer(n){return ((n[2]+n.slice(3,3+n[1]).reduce((a,b)=>a+b,0))%360+360)%360;}
function sevenCompass(s=0){const count=sevenCount(s,[4,6,8,10,12,14,16],6),early=s<=80,starts=[30,60,90,120,15,45],start=early?starts[fourRand(0,starts.length-1)]:fourRand(0,71)*5,step=early?(start%30===0?30:15):5,allowed=early?[30,60,90,120,180,15,45,270].filter(v=>v%step===0):sevenAngles(s);const turns=Array.from({length:count},()=>allowed[fourRand(0,allowed.length-1)]*(fourRand(0,1)?1:-1));if(turns.every(v=>v>0)||turns.every(v=>v<0))turns[turns.length-1]*=-1;const angle=((start+turns.reduce((a,b)=>a+b,0))%360+360)%360;const choices=shuffled([angle,...shuffled(Array.from({length:360/step},(_,i)=>i*step).filter(x=>x!==angle)).slice(0,4)]);return fourPuzzle('compass_turn',s,1,[count,start,...turns,...choices]);}
function sevenZeroConfig(s){return [sevenCount(s,[4,6,8,10,12,14,16],6),sevenCount(s,[1,1,2,3,4,5,6],1)];}
function sevenZero(s=0){const [cols,fixedCount]=sevenZeroConfig(s),fixed=[],pool=[];for(let row=0;row<3;row++){
 // Her satırda karşıt çiftler, ardından değerleri koruyan rastgele dengeleme.
 let values=[];for(let i=0;i<cols/2;i++){const v=fourRand(1,9);values.push(v,-v);}values=shuffled(values);
 for(let i=0;i<cols*3;i++){const a=fourRand(0,cols-1),b=fourRand(0,cols-1);if(a===b)continue;const d=fourRand(-3,3),x=values[a]+d,y=values[b]-d;if(x!==0&&y!==0&&Math.abs(x)<=9&&Math.abs(y)<=9){values[a]=x;values[b]=y;}}
 const positions=new Set(shuffled(Array.from({length:cols},(_,i)=>i)).slice(0,fixedCount));values.forEach((v,i)=>{if(positions.has(i))fixed.push(v+10);else{fixed.push(0);pool.push(v+10);}});
 }return fourPuzzle('zero_rows',s,pool.length,[cols,...fixed,...shuffled(pool)]);}
function sevenBarterAnswer(n){let v=n[2];for(let i=0;i<n[1]-1;i++){const a=n[3+n[1]+2*i],b=n[4+n[1]+2*i];v=v*b/a;if(!Number.isSafeInteger(v)||v<=0)return null;}return v;}
function sevenBarter(s=0){const count=sevenCount(s,[3,4,5,6,7,8,10],4),ids=shuffled(Array.from({length:20},(_,i)=>i)).slice(0,count);const initial=fourRand(0,1)?fourRand(1,20):10*fourRand(1,12);let value=initial;const rates=[];for(let i=0;i<count-1;i++){const options=[];for(let a=1;a<=9;a++)for(let b=1;b<=9;b++){const result=value*b/a;if(a!==b&&Number.isInteger(result)&&result>=1&&result<=9999)options.push([a,b,result]);}const [a,b,v]=options.length?options[fourRand(0,options.length-1)]:[1,1,value];rates.push(a,b);value=v;}return fourPuzzle('barter_chain',s,1,[count,initial,...ids,...rates]);}
const sevenFuelChoices=[];for(let speed=40;speed<=120;speed+=10)for(let distance=50;distance<=300;distance+=10)for(let rate=1;rate<=15;rate++){const fuel=distance*rate/speed;if(Number.isInteger(fuel)&&fuel>=1&&fuel<=15)sevenFuelChoices.push([distance,speed,rate]);}
function sevenFuel(s=0){const count=sevenCount(s,[4,6,8,10,12,14,16],6),roads=shuffled(Array.from({length:20},(_,i)=>i)).slice(0,count);const used=new Set();const data=roads.flatMap(id=>{const choices=sevenFuelChoices.filter(v=>!used.has(v[0]));const choice=choices[fourRand(0,choices.length-1)];used.add(choice[0]);return [id,...choice];});return fourPuzzle('fuel_route',s,1,[count,fourRand(0,9),...data]);}
function sevenFuelAnswer(n){let total=0;for(let i=0;i<n[1];i++){const pos=3+i*4;total+=n[pos+1]*n[pos+3]/n[pos+2];}return total;}
function sevenSymConfig(s){const n=sevenCount(s,[3,4,5,6,7,8,9],5);return [n,n===5?8:Math.max(2,Math.round(n*n*.32))];}
function sevenSymValid(g,n,total){if(g.length!==n*n||g.some((v,i)=>!Number.isInteger(v)||(n%2===1&&i===(n*n-1)/2?v!==total:v<1||v>20)))return false;for(let i=0;i<n*n;i++){const j=n*n-1-i;if(i!==j&&g[i]+g[j]!==total)return false;}for(let r=0;r<n;r++){if(new Set(g.slice(r*n,r*n+n)).size!==n||new Set(Array.from({length:n},(_,c)=>g[c*n+r])).size!==n)return false;}return true;}
function sevenSymGrid(n,total){const size=n*n,grid=Array(size).fill(0),rows=Array.from({length:n},()=>new Set()),cols=Array.from({length:n},()=>new Set());if(n%2){grid[(size-1)/2]=total;rows[n>>1].add(total);cols[n>>1].add(total);}const ids=shuffled(Array.from({length:Math.floor(size/2)},(_,i)=>i));const values=Array.from({length:20},(_,i)=>i+1).filter(v=>total-v>=1&&total-v<=20);
 let calls=0;function dfs(pos){if(pos===ids.length)return true;if(++calls>10000)return false;const a=ids[pos],b=size-1-a,ar=Math.floor(a/n),ac=a%n,br=Math.floor(b/n),bc=b%n;for(const x of shuffled(values)){const y=total-x;if(rows[ar].has(x)||cols[ac].has(x)||rows[br].has(y)||cols[bc].has(y)||(x===y&&(ar===br||ac===bc)))continue;grid[a]=x;grid[b]=y;rows[ar].add(x);cols[ac].add(x);rows[br].add(y);cols[bc].add(y);if(dfs(pos+1))return true;rows[ar].delete(x);cols[ac].delete(x);rows[br].delete(y);cols[bc].delete(y);grid[a]=grid[b]=0;}return false;}
 return dfs(0)?grid:null;
}
function sevenSym(s=0){const [n,fixedCount]=sevenSymConfig(s);let grid,total;for(let i=0;i<40;i++){total=fourRand(12,30);grid=sevenSymGrid(n,total);if(grid&&sevenSymValid(grid,n,total))break;grid=null;}if(!grid){ // constructive odd-modulus fallback, complementary 1..19, distinct rows/columns
 total=20;grid=Array.from({length:n*n},(_,i)=>((Math.floor(i/n)+i%n+19-(n-1)+9)%19)+1);if(n%2)grid[(n*n-1)/2]=total;
 }if(!sevenSymValid(grid,n,total))throw new Error('Simetri üretimi başarısız');const center=(n*n-1)/2;const ids=shuffled(Array.from({length:n*n},(_,i)=>i).filter(i=>n%2===0||i!==center));const given=new Set(ids.slice(0,fixedCount-(n%2)));if(n%2)given.add(center);const fixed=grid.map((v,i)=>given.has(i)?v:0),pool=shuffled(grid.filter((_,i)=>!given.has(i)));return fourPuzzle('symmetry_sum',s,pool.length,[n,total,...fixed,...pool]);}
function sevenGemConfig(s){if(s===0)return [10,2];if(s<=30)return [7,1];if(s<=60)return [10,2];if(s<=90)return [12,2];if(s<=120)return [13,3];return [17,4];}
function sevenGemNeighbors(i,n){return [i-n,i+n,i%n?i-1:-1,i%n<n-1?i+1:-1].filter(j=>j>=0&&j<n*n);}
function sevenGemRegions(reg,n){if(reg.length!==n*n||reg.some(v=>!Number.isInteger(v)||v<0||v>=n))return false;const sizes=[];for(let id=0;id<n;id++){const start=reg.indexOf(id);if(start<0)return false;const seen=new Set([start]),q=[start];while(q.length){for(const j of sevenGemNeighbors(q.pop(),n))if(reg[j]===id&&!seen.has(j)){seen.add(j);q.push(j);}}const count=reg.filter(x=>x===id).length;if(seen.size!==count)return false;sizes.push(count);}return new Set(sizes).size===n;}
function sevenGemValid(reg,n,k,g){if(!Array.isArray(g)||g.length!==n*k||new Set(g).size!==g.length||g.some(i=>!Number.isInteger(i)||i<0||i>=n*n))return false;const rows=Array(n).fill(0),cols=Array(n).fill(0),groups=Array(n).fill(0);for(let i=0;i<g.length;i++){const id=g[i],r=Math.floor(id/n),c=id%n;rows[r]++;cols[c]++;groups[reg[id]]++;for(let j=0;j<i;j++)if(Math.abs(r-Math.floor(g[j]/n))<=1&&Math.abs(c-g[j]%n)<=1)return false;}return [...rows,...cols,...groups].every(v=>v===k);}
function sevenGemLayout(s=0){const [n,k]=sevenGemConfig(s),pool=sevenGemTemplates[n],entry=pool[fourRand(0,pool.length-1)];let reg=entry[0].slice();const starSet=new Set(entry[1]);const neighbors=Array.from({length:n*n},(_,i)=>sevenGemNeighbors(i,n));const counts=Array(n).fill(0);reg.forEach(v=>counts[v]++);
 // Sınırdan mayınsız/sembolsüz bir hücreyi komşu bölgeye geçir; bağlantı ve farklı alanlar korunur.
 for(let j=0;j<100;j++){const id=fourRand(0,n*n-1);if(starSet.has(id))continue;const a=reg[id],b=reg[neighbors[id][fourRand(0,neighbors[id].length-1)]];if(a===b||counts[a]<=k+1)continue;const next=counts.slice();next[a]--;next[b]++;if(new Set(next).size!==n)continue;reg[id]=b;if(sevenGemRegions(reg,n)){counts[a]--;counts[b]++;}else reg[id]=a;}
 const transform=fourRand(0,7),rename=shuffled(Array.from({length:n},(_,i)=>i));function move(i){let r=Math.floor(i/n),c=i%n;if(transform&1)[r,c]=[c,r];if(transform&2)r=n-1-r;if(transform&4)c=n-1-c;return r*n+c;}
 const out=Array(n*n);for(let i=0;i<n*n;i++)out[move(i)]=rename[reg[i]];const stars=entry[1].map(move);if(!sevenGemRegions(out,n)||!sevenGemValid(out,n,k,stars))throw new Error('Bölge üretimi başarısız');return {p:fourPuzzle('gem_regions',s,n*k,[n,k,...out]),solution:stars};}
function sevenGem(s=0){return sevenGemLayout(s).p;}
function sevenFillSlots(n,start,cellCount,g){const fixed=n.slice(start,start+cellCount),pool=n.slice(start+cellCount);if(g.length!==pool.length||new Set(g).size!==g.length||g.some(v=>!Number.isInteger(v)||v<0||v>=pool.length))return null;let j=0;return fixed.map(v=>v===0?pool[g[j++]]:v);}
function sevenValidate(p,a){const g=a?.grid,n=p.numbers;if(!Array.isArray(g)||g.length!==p.target||!g.every(Number.isSafeInteger))return false;switch(p.gameKey){
 case 'solution_bottles':return sevenBottleAnswer(n).every((v,i)=>g[i]===v);
 case 'compass_turn':return g[0]>=0&&g[0]<5;
 case 'zero_rows':{const cols=n[1],v=sevenFillSlots(n,2,3*cols,g);return !!v&&[0,1,2].every(r=>v.slice(r*cols,(r+1)*cols).reduce((a,b)=>a+b-10,0)===0);}
 case 'barter_chain':return g[0]===sevenBarterAnswer(n);
 case 'fuel_route':return g[0]===sevenFuelAnswer(n);
 case 'symmetry_sum':{const v=sevenFillSlots(n,3,n[1]*n[1],g);return !!v&&sevenSymValid(v,n[1],n[2]);}
 case 'gem_regions':return sevenGemValid(n.slice(3),n[1],n[2],g);
 default:return false;
}}
function compassWrongPlan(raw,stage=null,difficulty='Standard'){const p=normalizeTwoPlayerFinishProfile(raw),score=stage===null?p.generalScore:tournamentBotSyntheticScoreForStage(stage),first=stage===null&&p.botGameCount<5;const chance=first?5000:score<1000?4000:score<10000?3000:score<100000?2000:score<1000000?1500:600;const config=gameDefinition('compass_turn'),range=first?config.botFirstFiveTimingSeconds:botScoreTimingRangeSeconds(config,score),time=secureBotFinishMsFromSecondRange(range,config.roundDurationMs-1),roll=secureRandomInt(0,10000);if(roll<chance)return {finishMs:time,leaveMs:null,forcedLoss:true,forcedLossReason:'bot_wrong_answer'};if(stage===null&&roll<chance+560)return {finishMs:null,leaveMs:secureRandomInt(0,120)*1000};if(stage===null&&roll<chance+560+(difficulty==='Hard'?2530:1070))return {finishMs:null,leaveMs:null};return {finishMs:time,leaveMs:null};}

// Dört yeni oyun: kare, şerit, aralık ve çapraz toplam.
function newSquareConfig(s){return s===0?[8,7,110]:[[4,7,110],[6,7,110],[8,7,110],[10,10,235],[12,17,390],[14,20,690],[16,26,1000]][fourBand(s)];}
function newNearest(v){const a=Math.floor(Math.sqrt(v));return v-a*a<(a+1)*(a+1)-v?a:a+1;}
function newSquare(s=0){const [count,lo,hi]=newSquareConfig(s),values=shuffled(Array.from({length:hi-lo+1},(_,i)=>i+lo).filter(v=>!Number.isInteger(Math.sqrt(v)))).slice(0,count);return fourPuzzle('nearest_square',s,count,values);}
function newStripConfig(s){return s===0?[4,4]:[[3,3],[4,4],[5,5],[6,6],[6,7],[7,7],[8,8]][fourBand(s)];}
function newStripLines(w,h){const out=[];for(let y=0;y<h;y++)for(let x=0;x<w;x++){const i=y*w+x;if(x+2<w)out.push([i,i+1,i+2]);if(y+2<h)out.push([i,i+w,i+2*w]);}return out;}
function newStrip(s=0){const [w,h]=newStripConfig(s);return fourPuzzle('strip_slide',s,3,[w,h,...Array.from({length:w*h},()=>fourRand(1,12))]);}
function newStripWin(n,g){if(g.length!==3)return false;const [s,w,h]=n,v=n.slice(3),lines=newStripLines(w,h),sum=a=>a.reduce((t,i)=>t+v[i],0),sorted=g.slice().sort((a,b)=>a-b);return lines.some(a=>a.every((v,i)=>v===sorted[i])&&sum(a)===Math.max(...lines.map(sum)));}
function newCrossConfig(s){return s===0?[4,6,15]:[[3,6,10],[4,6,15],[5,10,30],[6,13,40],[7,16,50],[8,22,60],[10,30,100]][fourBand(s)];}
function newCrossSums(g,n){return [...Array.from({length:n},(_,r)=>g.slice(r*n,(r+1)*n).reduce((a,b)=>a+b,0)),...Array.from({length:n},(_,c)=>Array.from({length:n},(_,r)=>g[r*n+c]).reduce((a,b)=>a+b,0))];}
function newCrossValid(g,n,max,sums){if(g.length!==n*n||g.some(v=>!Number.isInteger(v)||v<1||v>max))return false;for(let i=0;i<n;i++){if(new Set(g.slice(i*n,(i+1)*n)).size!==n||new Set(Array.from({length:n},(_,r)=>g[r*n+i])).size!==n)return false;}return newCrossSums(g,n).every((v,i)=>v===sums[i]);}
function newCrossLayout(s=0){const [n,k,max]=newCrossConfig(s);for(let tries=0;tries<3000;tries++){const g=[];let valid=true;for(let i=0;i<n*n;i++){const x=i%n,y=Math.floor(i/n),used=new Set([...g.slice(y*n,i),...Array.from({length:y},(_,r)=>g[r*n+x])]),options=Array.from({length:max},(_,j)=>j+1).filter(v=>!used.has(v));if(!options.length){valid=false;break;}g.push(options[fourRand(0,options.length-1)]);}if(!valid)continue;const sums=newCrossSums(g,n);if(new Set(sums).size!==2*n)continue;const fixed=new Set(shuffled(Array.from({length:n*n},(_,i)=>i)).slice(0,k));return {p:fourPuzzle('cross_sum',s,n*n-k,[n,...sums,...g.map((v,i)=>fixed.has(i)?v:0),...shuffled(g.filter((_,i)=>!fixed.has(i)))]),solution:g.filter((_,i)=>!fixed.has(i))};}throw new Error('Çapraz toplam üretilemedi');}
function newCross(s=0){return newCrossLayout(s).p;}
// Aynı seed + işlem indeksi hem Android hem sunucuda aynı ifadeyi üretir.
function rangeRng(seed){let v=((seed%2147483646)+2147483646)%2147483646+1;return m=>{v=v*48271%2147483647;return v%m;};}
function rangeConfig(n,i){const b=n[0]===0?-1:Math.min(6,Math.floor(i/50));const rng=rangeRng(n[1]+(b+2)*65537);if(b===0)return [0,10,5,10];if(b===1){const lo=20+10*rng(2);return [0,20,lo,lo+10];}const specs=b===-1?[1,50,20,100,2]:[[0,10,5,10,1],[0,20,20,40,1],[1,50,20,60,2],[1,80,30,110,2],[1,100,50,120,3],[1,120,70,140,3],[1,150,90,200,4]][b];const [min,max,lo,hi,width]=specs,d=10*(1+rng(width)),l=lo+10*rng((hi-lo-d)/10+1);return [min,max,l,l+d];}
function rangeFlags(n,block){const length=n[0]===0?30:50,flags=Array.from({length},(_,i)=>i<length/2),r=rangeRng(n[1]+block*104729+71237);for(let i=length-1;i>0;i--){const j=r(i+1);[flags[i],flags[j]]=[flags[j],flags[i]];}return flags;}
function rangeResult(a,b,op){return op===0?a+b:op===1?a-b:op===2?(a===1||b===1?null:a*b):b!==0&&a%b===0?a/b:null;}
function rangeItem(n,i){const [min,max,lo,hi]=rangeConfig(n,i),length=n[0]===0?30:50,inside=rangeFlags(n,Math.floor(i/length))[i%length],q=rangeRng(n[1]+i*130363+9719);for(let j=0;j<256;j++){const a=min+q(max-min+1),b=min+q(max-min+1),op=q(4),value=rangeResult(a,b,op);if(value!==null&&(value>=lo&&value<=hi)===inside)return {a,b,op,inside,lo,hi};}for(let op=0;op<4;op++)for(let a=min;a<=max;a++)for(let b=min;b<=max;b++){const value=rangeResult(a,b,op);if(value!==null&&(value>=lo&&value<=hi)===inside)return {a,b,op,inside,lo,hi};}throw new Error('Aralık üretilemedi');}
// V2: iki işlem aynı anda; 30 tur = 60 ifade. Eski seed biçimi kayıtlar için korunur.
function rangePaired(n){return n.length===3&&(n[2]===2||n[2]===3);}
function rangeCorrectSide(n,i){const q=rangeRng(n[1]+i*130363+83173);q(2147483647);q(2147483647);return q(2)+1;}
function rangePairItem(n,i,side){const [min,max,lo,hi]=rangeConfig(n,i*2),inside=side===rangeCorrectSide(n,i),q=rangeRng(n[1]+i*260729+side*65537+9719);for(let j=0;j<256;j++){const a=min+q(max-min+1),b=min+q(max-min+1),op=q(4),v=rangeResult(a,b,op);if(v!==null&&(n[2]===2||v>0&&v!==lo&&v!==hi)&&(v>=lo&&v<=hi)===inside)return {a,b,op,inside,lo,hi};}for(let op=0;op<4;op++)for(let a=min;a<=max;a++)for(let b=min;b<=max;b++){const v=rangeResult(a,b,op);if(v!==null&&(n[2]===2||v>0&&v!==lo&&v!==hi)&&(v>=lo&&v<=hi)===inside)return {a,b,op,inside,lo,hi};}throw new Error('Aralık çifti üretilemedi');}
function rangePuzzle(s=0){return fourPuzzle('target_range',s,s===0?60:0,[fourRand(1,1000000),3]);}
// İki bit/karar: 0=süre doldu, 1=sol, 2=sağ; 3 geçersiz.
function rangePairStatus(p,g){if(!Array.isArray(g)||!g.length||!g.every(Number.isSafeInteger))return null;const count=g[0],limit=p.target===0?1000000:p.target/2;if(count<0||count>limit||g.length!==1+Math.ceil(count/15)||g.slice(1).some(v=>v<0||v>=1073741824)||count%15&&g[g.length-1]>=2**(2*(count%15)))return null;let mistakes=0,hits=0;for(let i=0;i<count;i++){const choice=(g[1+Math.floor(i/15)]>>>(2*(i%15)))&3;if(choice===3)return null;if(choice===rangeCorrectSide(p.numbers,i))hits++;else mistakes++;if(mistakes>=3&&i+1!==count)return null;}return {count,mistakes,correct:hits,hits,terminal:mistakes===3||p.target>0&&count===limit,won:mistakes<3&&p.target>0&&count===limit};}
// 30 karar / tamsayı: uzun sonsuz koşularda kayıt ve cevap boyutu küçük kalır.
function rangeStatus(p,g){if(rangePaired(p.numbers))return rangePairStatus(p,g);if(!Array.isArray(g)||!g.length||!g.every(Number.isSafeInteger))return null;const count=g[0],limit=p.target===0?1000000:p.target;if(count<0||count>limit||g.length!==1+Math.ceil(count/30)||g.slice(1).some(v=>v<0||v>=1073741824)||count%30&&g[g.length-1]>=2**(count%30))return null;let mistakes=0,correct=0,hits=0,flags=[];const length=p.numbers[0]===0?30:50;for(let i=0;i<count;i++){if(i%length===0)flags=rangeFlags(p.numbers,Math.floor(i/length));const tap=((g[1+Math.floor(i/30)]>>>(i%30))&1)===1,inside=flags[i%length];if(tap===inside){correct++;if(tap)hits++;}else mistakes++;if(mistakes>=3&&i+1!==count)return null;}return {count,mistakes,correct,hits,terminal:mistakes===3||p.target>0&&count===p.target,won:mistakes<3&&p.target>0&&count===p.target};}
function rangeMinimumMs(p,g){if(rangePaired(p.numbers)){let misses=0;for(let i=0;i<g[0];i++)if(((g[1+Math.floor(i/15)]>>>(2*(i%15)))&3)===0)misses++;return misses*7000;}let taps=0;for(let i=1;i<g.length;i++){let v=g[i];while(v){v&=v-1;taps++;}}return (g[0]-taps)*7000;}
function newFourValidate(p,a){const g=a?.grid,n=p.numbers;if(p.gameKey==='target_range')return rangeStatus(p,g)?.terminal===true;if(!Array.isArray(g)||g.length!==p.target||!g.every(Number.isSafeInteger))return false;switch(p.gameKey){case 'nearest_square':return n.slice(1).every((v,i)=>g[i]===newNearest(v));case 'strip_slide':return newStripWin(n,g);case 'cross_sum':{const size=n[1],end=2+2*size+size*size,fixed=n.slice(2+2*size,end),pool=n.slice(end);if(pool.length){const sorted=g.slice().sort((a,b)=>a-b);if(pool.length!==g.length||pool.slice().sort((a,b)=>a-b).some((v,i)=>v!==sorted[i]))return false;}let j=0;return newCrossValid(fixed.map(v=>v||g[j++]),size,newCrossConfig(n[0])[2],n.slice(2,2+2*size));}default:return false;}}
function rangeWrongPlan(raw,stage=null,difficulty='Standard'){const p=normalizeTwoPlayerFinishProfile(raw),score=stage===null?p.generalScore:tournamentBotSyntheticScoreForStage(stage),first=stage===null&&p.botGameCount<5;const chance=first?5000:score<1000?4000:score<10000?3000:score<100000?2500:score<1000000?1500:1000;const config=gameDefinition('target_range'),range=first?config.botFirstFiveTimingSeconds:score<1000?config.botUnder1000TimingSeconds:botScoreTimingRangeSeconds(config,score),time=secureBotFinishMsFromSecondRange(range,config.roundDurationMs-1),roll=secureRandomInt(0,10000);if(roll<chance)return {finishMs:time,leaveMs:null,forcedLoss:true,forcedLossReason:'bot_three_mistakes'};if(stage===null&&roll<chance+560)return {finishMs:null,leaveMs:secureRandomInt(0,120)*1000};return {finishMs:time,leaveMs:null};}

// 15 oyun: soru üretimi ve sunucuda kurala dayalı cevap doğrulaması.
function f15Range(n){return Array.from({length:n},(_,i)=>i);}
function f15Pick(a){return a[fourRand(0,a.length-1)];}
function f15B(s){return s===0?2:Math.min(6,Math.floor((s-1)/20));}
function f15N(s){return s===0?6:[4,5,6,7,8,9,10][f15B(s)];}
function f15Edges(w,h,diag=false,out=false){const e=[];for(let i=0;i<w*h;i++){let x=i%w,y=Math.floor(i/w);for(let dy=-1;dy<=1;dy++)for(let dx=-1;dx<=1;dx++){if(!dx&&!dy||!diag&&dx&&dy)continue;let a=x+dx,b=y+dy,j=b*w+a;if(a>=0&&a<w&&b>=0&&b<h){if(j>i)e.push([i,j,dx,dy]);}else if(out)e.push([i,-1,dx,dy]);}}return e;}
// İç çapraz bağlantılar aynı birim karenin karşılıklı köşegenleriyse kesişir.
function f15CrossPairs(edges){
 const diagonals=new Map(), pairs=Array(edges.length).fill(-1);
 edges.forEach(([a,b,dx,dy],i)=>{if(b<0||!dx||!dy)return;const key=Math.min(a,b)- (dx<0?1:0);const other=diagonals.get(key);if(other!==undefined){pairs[i]=other;pairs[other]=i;}else diagonals.set(key,i);});
 return pairs;
}
function f15NoCross(edges,flags){return f15CrossPairs(edges).every((j,i)=>j<0||!flags[i]||!flags[j]);}
function f15DegreeVersion(n){return n.length===3+n[1]*n[1]&&n[n.length-1]===1;}
function f15Gcd(a,b){return b?f15Gcd(b,a%b):a;}
function f15MinRemainder(n){const lo=n[2]===2&&n[1]>=100?100:1;for(let v=lo;v<=n[1];v++){if(f15Range(n[2]).every(i=>v%n[3+2*i]===n[4+2*i]))return v;}return -1;}
function f15InverseAdjacent(a,b){return (Math.floor(a/10)===2&&Math.floor(b/10)===3||Math.floor(a/10)===3&&Math.floor(b/10)===2)&&a%10===b%10;}
function f15ElevatorValid(n){const floors=n[1],k=n[2],start=n[3],p=n.slice(4,4+2*k),opts=n.slice(4+2*k);if(!Number.isInteger(floors)||floors<6||floors>30||!Number.isInteger(k)||k<3||k>10||!Number.isInteger(start)||start<1||start>floors||p.length!==2*k||p.some(v=>!Number.isInteger(v)||v<1||v>floors))return false;let origins=p.filter((_,i)=>i%2===0);if(new Set(origins).size!==k||origins.includes(start)||origins.some((v,i)=>v===p[2*i+1]))return false;const answer=f15Elevator(n);return opts.length===5&&new Set(opts).size===5&&opts.includes(answer)&&opts.every(v=>Number.isInteger(v)&&v>0&&Math.abs(v-answer)<=10);}
function f15EdgeCycle(e,g,vertices){const adj=Array.from({length:vertices},()=>[]);e.forEach(([a,b],i)=>{if(g[i]){adj[a].push(b);adj[b].push(a);}});if(adj.some(a=>a.length!==0&&a.length!==2))return null;let start=adj.findIndex(a=>a.length);if(start<0)return null;const path=[];let a=start,prev=-1;do{path.push(a);const b=adj[a].find(x=>x!==prev);prev=a;a=b;if(path.length>vertices)return null;}while(a!==start);return path.length===adj.filter(a=>a.length).length?path:null;}
function f15Cycle(n,steps=100){ // basit kapalı yol: bir kenarı boş komşu kare etrafından dolaştır
 let path=[0,1,n+1,n];for(let t=0;t<steps;t++){let i=fourRand(0,path.length-1),a=path[i],b=path[(i+1)%path.length],dx=b%n-a%n,dy=Math.floor(b/n)-Math.floor(a/n),sign=f15Pick([-1,1]),x=a%n-dy*sign,y=Math.floor(a/n)+dx*sign,X=b%n-dy*sign,Y=Math.floor(b/n)+dx*sign;if(x<0||x>=n||X<0||X>=n||y<0||y>=n||Y<0||Y>=n)continue;let c=y*n+x,d=Y*n+X;if(path.includes(c)||path.includes(d))continue;path.splice(i+1,0,c,d);}return path;
}
function f15CycleFlags(n,path){const set=new Set(path.map((a,i)=>[a,path[(i+1)%path.length]].sort((a,b)=>a-b).join(',')));return f15Edges(n,n).map(([a,b])=>+set.has(`${a},${b}`));}
function f15Pearls(n,path){let turn=path.map((v,i)=>{let a=path[(i+path.length-1)%path.length],b=path[(i+1)%path.length];return a%n!==b%n&&Math.floor(a/n)!==Math.floor(b/n);});return path.map((v,i)=>{let a=turn[(i+path.length-1)%path.length],b=turn[(i+1)%path.length];return turn[i]?(!a&&!b?2:0):(a||b?1:0);});}
function f15Latin(n){let r=shuffled(f15Range(n)),c=shuffled(f15Range(n)),v=shuffled(f15Range(n).map(i=>i+1));return f15Range(n*n).map(i=>v[(r[Math.floor(i/n)]+c[i%n])%n]);}
function f15Snake(n){let p=f15Range(n*n).map(i=>Math.floor(i/n)*n+(Math.floor(i/n)%2?n-1-i%n:i%n));if(fourRand(0,1))p.reverse();if(fourRand(0,1))p=p.map(i=>i%n*n+Math.floor(i/n));return p;}
function f15CagePath(n){let p=f15Snake(n);for(let t=0;t<n*n*20;t++){if(fourRand(0,1))p.reverse();let a=p[0],c=p.slice(2).filter(i=>Math.abs(i%n-a%n)+Math.abs(Math.floor(i/n)-Math.floor(a/n))===1);if(!c.length)continue;let k=p.indexOf(f15Pick(c));p=[...p.slice(0,k).reverse(),...p.slice(k)];}return p;}
function f15Fixed(g,k){let set=new Set(shuffled(f15Range(g.length)).slice(0,k));return g.map((v,i)=>set.has(i)?v:0);}
function f15Cage(v,op){if(op===0)return v.reduce((a,b)=>a+b,0);if(op===2)return v.reduce((a,b)=>a*b,1);if(op===1&&v.length===2)return Math.abs(v[0]-v[1]);if(op===3&&v.length===2&&Math.max(...v)%Math.min(...v)===0)return Math.max(...v)/Math.min(...v);return -1;}
function f15Runs(mask,n){const runs=[];for(let i=0;i<n*n;i++)if(!mask[i]){let h=[],v=[];if(i%n<n-1&&mask[i+1])for(let j=i+1;j<n*n&&Math.floor(j/n)===Math.floor(i/n)&&mask[j];j++)h.push(j);if(i+n<n*n&&mask[i+n])for(let j=i+n;j<n*n&&mask[j];j+=n)v.push(j);if(h.length)runs.push([i,0,h]);if(v.length)runs.push([i,1,v]);}return runs;}
function f15BinValid(g,n){let lines=f15Range(n).flatMap(i=>[g.slice(i*n,(i+1)*n),f15Range(n).map(j=>g[j*n+i])]);return lines.every(a=>a.every(v=>v===0||v===1)&&a.reduce((a,b)=>a+b,0)===n/2&&a.every((v,i)=>i<2||v!==a[i-1]||v!==a[i-2]))&&new Set(lines.filter((_,i)=>i%2===0).map(a=>a.join(''))).size===n&&new Set(lines.filter((_,i)=>i%2===1).map(a=>a.join(''))).size===n;}
function f15Bin(n){for(let t=0;t<10000;t++){let a=shuffled([...Array(n/2).fill(0),...Array(n/2).fill(1)]);if(a.some((v,i)=>v===a[(i+1)%n]&&v===a[(i+2)%n]))continue;let g=f15Range(n*n).map(i=>a[(i%n+Math.floor(i/n))%n]);if(f15BinValid(g,n)){for(let j=0;j<n*n;j++){let a=fourRand(0,n-2),b=a+1,axis=fourRand(0,1),candidate=g.map((v,i)=>{let x=i%n,y=Math.floor(i/n);if(axis===0)y=y===a?b:y===b?a:y;else x=x===a?b:x===b?a:x;return g[y*n+x];});if(f15BinValid(candidate,n))g=candidate;}return g;}}throw Error('Binairo');}
function f15Elevator(n){let m=n[2],start=n[3],p=n.slice(4,4+2*m),memo=new Map();function dfs(pos,mask){if(mask===(1<<m)-1)return 0;let k=pos*1024+mask;if(memo.has(k))return memo.get(k);let best=Infinity;for(let i=0;i<m;i++)if(!(mask&(1<<i)))best=Math.min(best,Math.abs(pos-p[2*i])+Math.abs(p[2*i]-p[2*i+1])+dfs(p[2*i+1],mask|(1<<i)));memo.set(k,best);return best;}return dfs(start,0);}
function f15PermDigits(x){const a=String(x).split(''),out=[];function rec(p,left){if(!left.length){out.push(Number(p));return;}left.forEach((v,i)=>rec(p+v,left.filter((_,j)=>i!==j)));}rec('',a);return [...new Set(out)];}
function f15Apply(v,op,k){if(op===0)return v+k;if(op===1)return v-k;if(op===2)return v*k;return v%k===0?v/k:null;}
function f15Generate(key,s=0){const b=f15B(s),n=f15N(s);let a=[],g=[];const done=()=>({p:fourPuzzle(key,s,g.length,a),g});switch(key){
case 'balance_bar':{const k=s===0?5:[3,5,7,9,11,13,15][b],left=Math.ceil(k/2);for(let t=0;t<100000;t++){let d=[...shuffled(f15Range(10).map(i=>i+1)).slice(0,left).map(v=>10-v),...shuffled(f15Range(10).map(i=>i+1)).slice(0,k-left).map(v=>v+10)],w=f15Range(k).map(()=>fourRand(1,10));if(w.reduce((sum,v,i)=>sum+v*(d[i]-10),0)!==0)continue;if(new Set(w).size<2)continue;a=[k,...d,...shuffled(w)];g=w;return done();}throw Error('Denge');}
case 'digit_shift':{let k=s===0?5:[3,4,5,5,6,7,8][b],digits=b<3||s===0?2:3,values=f15Range(k).map(()=>Number(shuffled(f15Range(9).map(i=>i+1)).slice(0,digits).join('')));g=values.map(v=>f15Pick(f15PermDigits(v)));if(g.reduce((a,b)=>a+b,0)===values.reduce((a,b)=>a+b,0)){g[0]=f15PermDigits(values[0]).find(v=>v!==g[0])||g[0];}a=[g.reduce((a,b)=>a+b,0),...values];return done();}
case 'degree_links':{let z=s===0?5:[3,4,5,6,7,8,10][b],e=f15Edges(z,z,true,true),d=Array(z*z).fill(0),cross=f15CrossPairs(e);g=Array(e.length).fill(0);const add=i=>{g[i]=1;d[e[i][0]]++;if(e[i][1]>=0)d[e[i][1]]++;};for(let i of shuffled(f15Range(e.length)))if(Math.random()<.48&&(cross[i]<0||!g[cross[i]]))add(i);for(let i=0;i<d.length;i++)if(!d[i]){let j=f15Pick(e.map(([x,y],j)=>j).filter(j=>(e[j][0]===i||e[j][1]===i)&&(cross[j]<0||!g[cross[j]])));add(j);}a=[z,...d,1];return done();}
case 'remainder_hunt':{let k=s===0?3:[2,3,4,5,6,7,8][b],hi=s===0?500:[90,500,600,800,1000,1500,3000][b];for(let t=0;t<1000;t++){let d=shuffled(f15Range(8).map(i=>i+3)).slice(0,k),l=d.reduce((a,b)=>a*b/f15Gcd(a,b),1),lo=k===2?Math.min(20,l):100;if(l<lo)continue;let v=fourRand(lo,Math.min(hi,l));a=[hi,k,...d.flatMap(x=>[x,v%x])];g=[f15MinRemainder([s,...a])];if(g[0]===v)return done();}throw Error('Kalan');}
case 'elevator_route':{let floors=s===0?10:[6,10,12,15,20,25,30][b],k=s===0?4:[3,4,5,6,7,8,10][b];for(let tries=0;tries<1000;tries++){let start=fourRand(1,floors),p=shuffled(f15Range(floors).map(i=>i+1).filter(x=>x!==start)).slice(0,k);if(p.some((v,i)=>i<Math.floor(k/2)?v===1:v===floors))continue;let q=p.flatMap((v,i)=>[v,i<Math.floor(k/2)?fourRand(1,v-1):fourRand(v+1,floors)]);let vals=[s,floors,k,start,...q],correct=f15Elevator(vals),opts=shuffled([correct,...shuffled(f15Range(21).map(i=>correct+i-10).filter(v=>v>0&&v!==correct)).slice(0,4)]);a=[floors,k,start,...q,...opts];if(!f15ElevatorValid([s,...a]))continue;g=[correct];return done();}throw Error('Asansör');}
case 'operation_order':{let k=s===0?6:[4,6,8,10,12,14,16][b];for(let t=0;t<10000;t++){let start=fourRand(2,10),v=start,ops=shuffled([...f15Range(4),...f15Range(k-4).map(()=>fourRand(0,3))]),moves=[];for(let op of ops){let choices=f15Range(9).map(i=>i+1).filter(x=>(op<2||x>1)&&(!moves.length||!f15InverseAdjacent(moves[moves.length-1],op*10+x))&&f15Apply(v,op,x)!==null&&f15Apply(v,op,x)>=1&&f15Apply(v,op,x)<=300);if(!choices.length)break;let x=f15Pick(choices);v=f15Apply(v,op,x);moves.push(op*10+x);}if(moves.length!==k||v<2||v>100)continue;let ids=shuffled(f15Range(k));for(let r=0;r<40&&ids.some((id,i)=>i>0&&f15InverseAdjacent(moves[ids[i-1]],moves[id]));r++)ids=shuffled(ids);if(ids.some((id,i)=>i>0&&f15InverseAdjacent(moves[ids[i-1]],moves[id])))continue;a=[start,v,...ids.map(i=>moves[i])];g=f15Range(k).map(i=>ids.indexOf(i));return done();}throw Error('Hamle');}
case 'slitherlink':{let z=s===0?6:[4,6,8,9,10,11,12][b],count=Math.floor(z*z/3),zeroLo=Math.ceil(count/6),zeroHi=Math.floor(count/5),edges=f15Edges(z+1,z+1);for(let t=0;t<1000;t++){let path=f15Cycle(z+1,fourRand(z*z, z*z*12));g=f15CycleFlags(z+1,path);let lookup=new Map(edges.map(([x,y],i)=>[`${x},${y}`,g[i]]));let vals=f15Range(z*z).map(i=>{let x=i%z,y=Math.floor(i/z),j=y*(z+1)+x;return lookup.get(`${j},${j+1}`)+lookup.get(`${j},${j+z+1}`)+lookup.get(`${j+1},${j+z+2}`)+lookup.get(`${j+z+1},${j+z+2}`);});let zeros=shuffled(f15Range(z*z).filter(i=>vals[i]===0)),positive=shuffled(f15Range(z*z).filter(i=>vals[i]>0&&vals[i]<=3)),zc=fourRand(zeroLo,zeroHi);if(zeros.length<zc||positive.length<count-zc)continue;let keep=new Set([...zeros.slice(0,zc),...positive.slice(0,count-zc)]);a=[z,...vals.map((v,i)=>keep.has(i)?v+1:0)];return done();}throw Error('Slitherlink');}
case 'kenken':{let z=s===0?6:[3,5,6,7,8,9,9][b],count=s===0?10:[4,6,10,22,28,35,15][b],max=s===0?4:[3,3,4,4,4,5,5][b],v=f15Latin(z),path=f15CagePath(z),reg=Array(z*z),clues=[];while(path.length){let sizes=f15Range(max-1).map(i=>i+2).filter(k=>k<=path.length&&path.length-k!==1),k=f15Pick(sizes),cells=path.splice(0,k),values=cells.map(i=>v[i]),op=f15Pick([0,1,2,3].filter(op=>f15Cage(values,op)>0));cells.forEach(i=>reg[i]=clues.length/2);clues.push(op,f15Cage(values,op));}a=[z,clues.length/2,...reg,...clues,...f15Fixed(v,count)];g=v;return done();}
case 'binairo':{let z=s===0?6:[4,6,8,10,12,14,14][b],count=s===0?13:[6,13,24,37,54,74,74][b];g=f15Bin(z).map(v=>v+1);a=[z,...f15Fixed(g,count)];return done();}
case 'battery_fill':{let z=n,reg=Array(z*z),paths=[],remaining=new Set(f15Range(z*z));while(remaining.size){let start=f15Pick([...remaining]),line=[start],dirs=shuffled([[1,0],[-1,0],[0,1],[0,-1]]);remaining.delete(start);for(let [dx,dy] of dirs){let x=start%z,y=Math.floor(start/z),p=[];while(p.length<fourRand(1,4)){x+=dx;y+=dy;let j=y*z+x;if(x<0||x>=z||y<0||y>=z||!remaining.has(j))break;p.push(j);}if(p.length){line.push(...p);p.forEach(j=>remaining.delete(j));break;}}if(line.length>1&&line[0]%z===line[1]%z&&line[0]<line[line.length-1])line.reverse();paths.push(line);}g=paths.map(p=>fourRand(0,p.length));let filled=Array(z*z).fill(0);paths.forEach((p,i)=>p.forEach((j,k)=>{reg[j]=i*16+k;filled[j]=+(k<g[i]);}));a=[z,paths.length,...reg,...f15Range(z).map(i=>filled.slice(i*z,(i+1)*z).reduce((a,b)=>a+b,0)),...f15Range(z).map(i=>f15Range(z).reduce((a,j)=>a+filled[j*z+i],0))];return done();}
case 'kakuro':{let z=s===0?8:[6,7,8,9,10,11,12][b];for(let t=0;t<10000;t++){let mask=f15Range(z*z).map(i=>+(i%z!==0&&i>=z&&Math.random()>.20));for(let pass=0;pass<4;pass++){let runs=f15Runs(mask,z);for(let [,,r] of runs){if(r.length===1)mask[r[0]]=0;else if(r.length>9)mask[r[4]]=0;}}let runs=f15Runs(mask,z);if(runs.some(r=>r[2].length<2||r[2].length>9)||mask.reduce((a,b)=>a+b,0)<Math.floor(z*z/4)+2)continue;let perm=shuffled(f15Range(9).map(i=>i+1)),xoff=fourRand(0,8),yoff=fourRand(0,8);g=mask.map((v,i)=>v?perm[(i%z+xoff+Math.floor(i/z)+yoff)%9]:0);let h=Array(z*z).fill(0),v=h.slice();for(let [i,d,r] of runs)(d?v:h)[i]=r.reduce((sum,j)=>sum+g[j],0);let fixed=Array(z*z).fill(0);for(let i of shuffled(f15Range(z*z).filter(i=>mask[i])).slice(0,Math.floor(mask.reduce((a,b)=>a+b,0)/4)))fixed[i]=g[i];a=[z,...mask,...h,...v,...fixed];return done();}throw Error('Kakuro');}
case 'masyu':{let z=s===0?8:[6,7,8,9,10,11,12][b],k=Math.round(z*z*.15);for(let t=0;t<5000;t++){let small=Math.ceil(z/2),coarse=f15Cycle(small,fourRand(small*small,small*small*7)),ox=fourRand(0,z-1-2*(small-1)),oy=fourRand(0,z-1-2*(small-1)),path=coarse.flatMap((v,i)=>{let w=coarse[(i+1)%coarse.length],x=2*(v%small)+ox,y=2*Math.floor(v/small)+oy,dx=w%small-v%small,dy=Math.floor(w/small)-Math.floor(v/small);return [y*z+x,(y+dy)*z+x+dx];}),pearls=f15Pearls(z,path),white=shuffled(path.filter((_,i)=>pearls[i]===1)),black=shuffled(path.filter((_,i)=>pearls[i]===2));if(white.length<k||black.length<k)continue;let clues=Array(z*z).fill(0);white.slice(0,k).forEach(i=>clues[i]=1);black.slice(0,k).forEach(i=>clues[i]=2);g=f15CycleFlags(z,path);a=[z,...clues];return done();}throw Error('Masyu');}
case 'hidato_arrow':{let z=s===0?4:[3,4,5,6,7,8,9][b],path=f15Snake(z); // rastgele geçerli doğrultulu 2-opt ile sıçramalı zincir
function aligned(a,b){let x=Math.abs(a%z-b%z),y=Math.abs(Math.floor(a/z)-Math.floor(b/z));return !x||!y||x===y;}
for(let t=0;t<z*z*30;t++){let i=fourRand(0,path.length-2),j=fourRand(i+1,path.length-1);if((i===0||aligned(path[i-1],path[j]))&&(j===path.length-1||aligned(path[i],path[j+1])))path.splice(i,j-i+1,...path.slice(i,j+1).reverse());}let dirs=Array(z*z).fill(8),v=Array(z*z);path.forEach((p,i)=>{v[p]=i+1;if(i+1<path.length){let q=path[i+1],dx=Math.sign(q%z-p%z),dy=Math.sign(Math.floor(q/z)-Math.floor(p/z));dirs[p]=(dy+1)*3+dx+1;}});dirs[path[path.length-1]]=9;let k=Math.round(z*z*.3),fixed=f15Fixed(v,k);fixed.fill(0);let kept=[path[0],path[path.length-1],...shuffled(path.slice(1,-1)).slice(0,k-2)];kept.forEach(i=>fixed[i]=v[i]);a=[z,...dirs,...fixed];g=v;return done();}
case 'factor_blocks':{a=[fourRand(1,1000000),1];g=[];return {p:fourPuzzle(key,s,s===0?50:0,a),g};}
case 'slant':{let z=n,par=f15Range((z+1)**2);function root(x){while(par[x]!==x)x=par[x];return x;}let counts=Array(par.length).fill(0);g=Array(z*z).fill(0);for(let i of shuffled(f15Range(z*z))){let j=Math.floor(i/z)*(z+1)+i%z,opts=shuffled([0,1]);let v=opts.find(v=>root(j+(v?1:0))!==root(j+z+(v?1:2)));if(v===undefined)throw Error('Slant cycle');let x=j+(v?1:0),y=j+z+(v?1:2);par[root(x)]=root(y);g[i]=v;counts[x]++;counts[y]++;}let keep=new Set(shuffled(f15Range(par.length)).slice(0,Math.round(z*z*.4)));a=[z,...counts.map((v,i)=>keep.has(i)?v+1:0)];return done();}
}}
function f15Puzzle(key,s=0){for(let i=0;i<20;i++)try{return f15Generate(key,s).p;}catch(e){if(i===19)throw e;}}
function f15LineValid(g,n){return g.every(v=>Number.isInteger(v)&&v>=1&&v<=n)&&f15Range(n).every(i=>new Set(g.slice(i*n,(i+1)*n)).size===n&&new Set(f15Range(n).map(j=>g[j*n+i])).size===n);}
function f15Validate(p,a){let n=p.numbers,z=n[1],g=a?.grid;if(!Array.isArray(g))return false;if(p.gameKey==='factor_blocks')return f15BlockReplay(p,g)?.terminal===true;if(g.length!==p.target||g.some(v=>v!==null&&!Number.isSafeInteger(v)))return false;let b=g.map(v=>v??0);switch(p.gameKey){
case 'balance_bar':return b.slice().sort((a,b)=>a-b).join()===n.slice(2+z).sort((a,b)=>a-b).join()&&b.reduce((a,v,i)=>a+v*(n[2+i]-10),0)===0;
case 'digit_shift':return b.reduce((a,b)=>a+b,0)===z&&b.every((v,i)=>f15PermDigits(n[i+2]).includes(v));
case 'degree_links':{if(b.some(v=>v!==0&&v!==1))return false;let d=Array(z*z).fill(0),edges=f15Edges(z,z,true,true);if(f15DegreeVersion(n)&&!f15NoCross(edges,b))return false;edges.forEach(([x,y],i)=>{if(b[i]){d[x]++;if(y>=0)d[y]++;}});return d.every((v,i)=>v===n[i+2]);}
case 'remainder_hunt':return b[0]>0&&b[0]===f15MinRemainder(n);
case 'elevator_route':return f15ElevatorValid(n)&&b[0]===f15Elevator(n);
case 'operation_order':{if(new Set(b).size!==b.length||b.some(v=>v<0||v>=b.length)||g.some(v=>v===null))return false;let v=z;for(let i of b){let m=n[3+i];v=f15Apply(v,Math.floor(m/10),m%10);if(v===null||v<1||v>300)return false;}return v===n[2];}
case 'slitherlink':case 'masyu':{if(b.some(v=>v!==0&&v!==1))return false;let w=z+(p.gameKey==='slitherlink'?1:0),e=f15Edges(w,w),path=f15EdgeCycle(e,b,w*w);if(!path)return false;if(p.gameKey==='masyu'){let types=f15Pearls(w,path);return n.slice(2).every((v,i)=>!v||path.includes(i)&&types[path.indexOf(i)]===v);}let lookup=new Map(e.map(([x,y],i)=>[`${x},${y}`,b[i]]));return n.slice(2).every((v,i)=>{if(!v)return true;let j=Math.floor(i/z)*w+i%z;return v-1===lookup.get(`${j},${j+1}`)+lookup.get(`${j},${j+w}`)+lookup.get(`${j+1},${j+w+1}`)+lookup.get(`${j+w},${j+w+1}`);});}
case 'kenken':{let k=n[2],reg=n.slice(3,3+z*z),cl=n.slice(3+z*z,3+z*z+2*k),fixed=n.slice(3+z*z+2*k);let v=b.map((v,i)=>fixed[i]||v);return f15LineValid(v,z)&&f15Range(k).every(i=>f15Cage(v.filter((_,j)=>reg[j]===i),cl[i*2])===cl[i*2+1]);}
case 'binairo':return f15BinValid(b.map((v,i)=>(n[i+2]||v)-1),z);
case 'battery_fill':{let k=n[2],reg=n.slice(3,3+z*z),v=reg.map(r=>+(r%16<b[Math.floor(r/16)])),s=n.slice(3+z*z);return b.every((x,i)=>x>=0&&x<=reg.filter(r=>Math.floor(r/16)===i).length)&&f15Range(z).every(i=>v.slice(i*z,(i+1)*z).reduce((a,b)=>a+b,0)===s[i]&&f15Range(z).reduce((a,j)=>a+v[j*z+i],0)===s[z+i]);}
case 'kakuro':{let mask=n.slice(2,2+z*z),h=n.slice(2+z*z,2+2*z*z),v=n.slice(2+2*z*z,2+3*z*z),f=n.slice(2+3*z*z);if(f.some((x,i)=>x&&b[i]!==0&&b[i]!==x))return false;let values=b.map((x,i)=>f[i]||x);return values.every((x,i)=>mask[i]?x>=1&&x<=9:x===0)&&f15Runs(mask,z).every(([i,d,r])=>{let vals=r.map(j=>values[j]);return new Set(vals).size===vals.length&&vals.reduce((a,b)=>a+b,0)===(d?v:h)[i];});}
case 'hidato_arrow':{let d=n.slice(2,2+z*z),f=n.slice(2+z*z),v=b.map((v,i)=>f[i]||v);return new Set(v).size===v.length&&v.every(x=>x>=1&&x<=v.length)&&v.every((x,i)=>{if(x===v.length)return d[i]===9;let j=v.indexOf(x+1),dx=j%z-i%z,dy=Math.floor(j/z)-Math.floor(i/z);return (!dx||!dy||Math.abs(dx)===Math.abs(dy))&&d[i]===(Math.sign(dy)+1)*3+Math.sign(dx)+1;});}
case 'slant':{if(g.some(v=>v!==0&&v!==1))return false;let par=f15Range((z+1)**2),c=par.map(()=>0);function root(x){while(par[x]!==x)x=par[x];return x;}for(let i=0;i<b.length;i++){let j=Math.floor(i/z)*(z+1)+i%z,x=j+(b[i]?1:0),y=j+z+(b[i]?1:2);if(root(x)===root(y))return false;par[root(x)]=root(y);c[x]++;c[y]++;}return n.slice(2).every((v,i)=>!v||v===c[i]+1);}
}return false;}
// Alanı sabit dikdörtgenler, deterministik parça dizisi ve sunucuda tekrar oynatma.
function f15BlockArea(seed,i,version=0){let r=rangeRng(seed+i*130363+9719);const areas=version===1?[2,3,4,5,6,7,8,9,10,12,14,15,16]:[2,3,4,5,6,7,8,9,10,12,14,15,16,18,20,21,24];return areas[r(areas.length)];}
function f15BlockShapes(a){return f15Range(16).map(i=>i+1).filter(w=>a%w===0&&a/w<=16).map(w=>[w,a/w]);}
function f15BlockReplay(p,g){if(!Array.isArray(g)||g.length>10000||g.some(v=>!Number.isInteger(v)||v<0||v>=256))return null;let board=Array(256).fill(0),rows=0,terminal=false,won=false;for(let i=0;i<g.length;i++){if(terminal)return null;let a=f15BlockArea(p.numbers[1],i,p.numbers[2]||0),sh=f15BlockShapes(a),x=g[i]%16,idx=Math.floor(g[i]/16);if(idx>=sh.length)return null;let [w,h]=sh[idx];if(x+w>16)return null;let fits=y=>y+h<=16&&f15Range(h).every(d=>f15Range(w).every(c=>!board[(y+d)*16+x+c]));if(!fits(0)){if(i!==g.length-1)return null;terminal=true;break;}let y=0;while(fits(y+1))y++;for(let d=0;d<h;d++)for(let c=0;c<w;c++)board[(y+d)*16+x+c]=a;let keep=[];for(let r=0;r<16;r++){let v=board.slice(r*16,r*16+16);if(v.every(Boolean))rows++;else keep.push(...v);}board=[...Array(256-keep.length).fill(0),...keep];if(p.target>0&&(rows>=5||i+1===p.target)){terminal=true;won=rows>=5;}}return {board,rows,terminal,won,hits:rows};}
function f15BlockPlan(raw,stage=null){const p=normalizeTwoPlayerFinishProfile(raw),score=stage===null?p.generalScore:tournamentBotSyntheticScoreForStage(stage),first=stage===null&&p.botGameCount<5,config=gameDefinition('factor_blocks'),time=secureBotFinishMsFromSecondRange(first?config.botFirstFiveTimingSeconds:score<1000?config.botUnder1000TimingSeconds:botScoreTimingRangeSeconds(config,score),299999),roll=secureRandomInt(0,10000);const chance=first?5000:score<1000?4000:0;if(roll<chance)return {finishMs:time,leaveMs:null,forcedLoss:true,forcedLossReason:'bot_wrong_answer'};if(stage===null&&roll<chance+560)return {finishMs:null,leaveMs:secureRandomInt(0,120)*1000};return {finishMs:time,leaveMs:null};}

const GAME_HANDLERS = Object.freeze({
  balance_bar: Object.freeze({key:"balance_bar",createPuzzle:()=>f15Puzzle("balance_bar"),validateAnswer:f15Validate}), 
  digit_shift: Object.freeze({key:"digit_shift",createPuzzle:()=>f15Puzzle("digit_shift"),validateAnswer:f15Validate}), 
  degree_links: Object.freeze({key:"degree_links",createPuzzle:()=>f15Puzzle("degree_links"),validateAnswer:f15Validate}), 
  remainder_hunt: Object.freeze({key:"remainder_hunt",createPuzzle:()=>f15Puzzle("remainder_hunt"),validateAnswer:f15Validate}), 
  elevator_route: Object.freeze({key:"elevator_route",createPuzzle:()=>f15Puzzle("elevator_route"),validateAnswer:f15Validate}), 
  operation_order: Object.freeze({key:"operation_order",createPuzzle:()=>f15Puzzle("operation_order"),validateAnswer:f15Validate}), 
  slitherlink: Object.freeze({key:"slitherlink",createPuzzle:()=>f15Puzzle("slitherlink"),validateAnswer:f15Validate}), 
  kenken: Object.freeze({key:"kenken",createPuzzle:()=>f15Puzzle("kenken"),validateAnswer:f15Validate}), 
  binairo: Object.freeze({key:"binairo",createPuzzle:()=>f15Puzzle("binairo"),validateAnswer:f15Validate}), 
  battery_fill: Object.freeze({key:"battery_fill",createPuzzle:()=>f15Puzzle("battery_fill"),validateAnswer:f15Validate}), 
  kakuro: Object.freeze({key:"kakuro",createPuzzle:()=>f15Puzzle("kakuro"),validateAnswer:f15Validate}), 
  masyu: Object.freeze({key:"masyu",createPuzzle:()=>f15Puzzle("masyu"),validateAnswer:f15Validate}), 
  hidato_arrow: Object.freeze({key:"hidato_arrow",createPuzzle:()=>f15Puzzle("hidato_arrow"),validateAnswer:f15Validate}), 
  factor_blocks: Object.freeze({key:"factor_blocks",createPuzzle:()=>f15Puzzle("factor_blocks"),validateAnswer:f15Validate,isWinningAnswer:(p,a)=>f15BlockReplay(p,a?.grid)?.won===true}), 
  slant: Object.freeze({key:"slant",createPuzzle:()=>f15Puzzle("slant"),validateAnswer:f15Validate}), 
  nearest_square: Object.freeze({key:"nearest_square",createPuzzle:()=>newSquare(),validateAnswer:newFourValidate}),
  strip_slide: Object.freeze({key:"strip_slide",createPuzzle:()=>newStrip(),validateAnswer:newFourValidate}),
  target_range: Object.freeze({key:"target_range",createPuzzle:()=>rangePuzzle(),validateAnswer:newFourValidate,isWinningAnswer:(p,a)=>rangeStatus(p,a?.grid)?.won===true}),
  cross_sum: Object.freeze({key:"cross_sum",createPuzzle:()=>newCross(),validateAnswer:newFourValidate}),

  solution_bottles: Object.freeze({key:"solution_bottles",createPuzzle:()=>sevenBottle(),validateAnswer:sevenValidate}),
  compass_turn: Object.freeze({key:"compass_turn",createPuzzle:()=>sevenCompass(),validateAnswer:sevenValidate,isWinningAnswer:(p,a)=>sevenValidate(p,a)&&p.numbers[3+p.numbers[1]+a.grid[0]]===sevenCompassAnswer(p.numbers)}),
  zero_rows: Object.freeze({key:"zero_rows",createPuzzle:()=>sevenZero(),validateAnswer:sevenValidate}),
  barter_chain: Object.freeze({key:"barter_chain",createPuzzle:()=>sevenBarter(),validateAnswer:sevenValidate}),
  fuel_route: Object.freeze({key:"fuel_route",createPuzzle:()=>sevenFuel(),validateAnswer:sevenValidate}),
  symmetry_sum: Object.freeze({key:"symmetry_sum",createPuzzle:()=>sevenSym(),validateAnswer:sevenValidate}),
  gem_regions: Object.freeze({key:"gem_regions",createPuzzle:()=>sevenGem(),validateAnswer:sevenValidate}),

  train_load: Object.freeze({key:"train_load",createPuzzle:()=>tenTrain(),validateAnswer:tenValidate}), 
  gear_balance: Object.freeze({key:"gear_balance",createPuzzle:()=>tenGear(),validateAnswer:tenValidate}), 
  pipe_flow: Object.freeze({key:"pipe_flow",createPuzzle:()=>tenPipe(),validateAnswer:tenValidate}), 
  circuit_resistance: Object.freeze({key:"circuit_resistance",createPuzzle:()=>tenCircuit(),validateAnswer:tenValidate}), 
  rectangle_fit: Object.freeze({key:"rectangle_fit",createPuzzle:()=>tenRect(),validateAnswer:tenValidate}), 
  team_ranking: Object.freeze({key:"team_ranking",createPuzzle:()=>tenRanking(),validateAnswer:tenValidate}), 
  knot_solver: Object.freeze({key:"knot_solver",createPuzzle:()=>tenKnot(),validateAnswer:tenValidate}), 
  mine_field: Object.freeze({key:"mine_field",createPuzzle:()=>tenMine(),validateAnswer:tenValidate,isWinningAnswer:(p,a)=>tenMineStatus(p,a?.grid)?.won===true}), 
  star_constellation: Object.freeze({key:"star_constellation",createPuzzle:()=>tenStars(),validateAnswer:tenValidate}), 
  clock_math: Object.freeze({key:"clock_math",createPuzzle:()=>tenClock(),validateAnswer:tenValidate}), 
  total_profit: Object.freeze({key:"total_profit",createPuzzle:()=>profitPuzzle(),validateAnswer:validateTrioAnswer}),
  password_hunt: Object.freeze({key:"password_hunt",createPuzzle:()=>passwordPuzzle(),validateAnswer:validateTrioAnswer}),
  prime_balloons: Object.freeze({key:"prime_balloons",createPuzzle:()=>primePuzzle(),validateAnswer:validateTrioAnswer,isWinningAnswer:(p,a)=>validateTrioAnswer(p,a)&&primeHitResult(p,a.grid).correct===50}),
  peak_route: Object.freeze({key:"peak_route",createPuzzle:()=>peakPuzzle(),validateAnswer:validateNewAnswer}),
  zero_balance: Object.freeze({key:"zero_balance",createPuzzle:()=>zeroPuzzle(),validateAnswer:validateNewAnswer}),
  number_machine: Object.freeze({key:"number_machine",createPuzzle:()=>machinePuzzle(),validateAnswer:validateNewAnswer}),
  shape_logic: Object.freeze({key:"shape_logic",createPuzzle:()=>logicPuzzle(),validateAnswer:validateNewAnswer,isWinningAnswer:(p,a)=>validateNewAnswer(p,a)&&a.grid[0]===logicAnswer(p.numbers)}),
  coordinate_route: Object.freeze({key:"coordinate_route",createPuzzle:()=>coordinatePuzzle(),validateAnswer:validateFourAnswer}),
  fixed_chain: Object.freeze({key:"fixed_chain",createPuzzle:()=>chainPuzzle(),validateAnswer:validateFourAnswer}),
  water_balance: Object.freeze({key:"water_balance",createPuzzle:()=>waterPuzzle(),validateAnswer:validateFourAnswer}),
  speed_race: Object.freeze({key:"speed_race",createPuzzle:()=>speedPuzzle(),validateAnswer:validateFourAnswer}),
  number_route: Object.freeze({key:"number_route", createPuzzle:()=>generateRoutePuzzle(false), validateAnswer:(p,a)=>validateDigitAttackChallengeAnswer(p,a), isWinningAnswer:(p,a)=>digitAttackAnswerIsWinning(p,a)}),
  sets: Object.freeze({key:"sets", createPuzzle: () => generateSetsPuzzle(), validateAnswer: (puzzle, answer) => validateSetsAnswer(puzzle, answer)}),
  operation_match: Object.freeze({
    key: "operation_match", createPuzzle: () => generateOperationMatchPuzzle(),
    validateAnswer: (puzzle, answer) => validateOperationMatchAnswer(puzzle, answer),
  }),
  animal_value: Object.freeze({
    key: "animal_value",
    createPuzzle: () => generateAnimalValuePuzzle(),
    validateAnswer: (puzzle, answer) => validateAnimalValueAnswer(puzzle, answer),
  }),
  target_number: Object.freeze({
    key: "target_number",
    createPuzzle: (difficultyValue) => ({
      ...generateSecurePuzzle(difficultyValue),
      gameKey: "target_number",
      initialGrid: [],
    }),
    validateAnswer: (puzzle, answer) => validateTargetNumberChallengeAnswer(puzzle, answer),
  }),
  equal_sum: Object.freeze({
    key: "equal_sum",
    createPuzzle: () => generateEqualSumPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteEqualSumAnswer(puzzle, Array.isArray(answer?.numberSlots) ? answer.numberSlots : [])
      : validateEqualSumChallengeAnswer(puzzle, Array.isArray(answer?.numberSlots) ? answer.numberSlots : []),
  }),
  total_equals: Object.freeze({
    key: "total_equals",
    createPuzzle: () => generateTotalEqualsPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteTotalEqualsAnswer(puzzle, answer)
      : validateTotalEqualsChallengeAnswer(puzzle, answer),
  }),
  ratio_proportion: Object.freeze({
    key: "ratio_proportion",
    createPuzzle: () => generateRatioProportionPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteRatioAnswer(puzzle, answer)
      : validateRatioProportionAnswer(puzzle, answer),
  }),
  total_match: Object.freeze({
    key: "total_match",
    createPuzzle: () => generateTotalMatchPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteTotalMatchAnswer(puzzle, answer)
      : validateTotalMatchAnswer(puzzle, answer),
  }),
  triple_balance: Object.freeze({
    key: "triple_balance",
    createPuzzle: () => generateTripleBalancePuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteTripleBalanceAnswer(puzzle, answer)
      : validateTripleBalanceAnswer(puzzle, answer),
  }),
  sort_order: Object.freeze({
    key: "sort_order",
    createPuzzle: () => generateSortOrderPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteSortOrderAnswer(puzzle, answer)
      : validateSortOrderAnswer(puzzle, answer),
  }),
  dual_pyramid: Object.freeze({
    key: "dual_pyramid",
    createPuzzle: () => generateDualPyramidPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteDualPyramidAnswer(puzzle, answer)
      : validateDualPyramidAnswer(puzzle, answer),
  }),
  wrong_numbers: Object.freeze({
    key: "wrong_numbers",
    createPuzzle: () => generateWrongNumbersPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteWrongNumbersAnswer(puzzle, answer)
      : validateWrongNumbersAnswer(puzzle, answer),
  }),
  digit_hunt: Object.freeze({
    key: "digit_hunt",
    createPuzzle: () => generateDigitHuntPuzzle(),
    validateAnswer: (puzzle, answer) => validateDigitHuntAnswer(puzzle, answer),
    isWinningAnswer: () => true,
  }),
  next_number: Object.freeze({
    key: "next_number",
    createPuzzle: () => generateNextNumberPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteNextNumberAnswer(puzzle, answer)
      : validateNextNumberChallengeAnswer(puzzle, answer),
  }),
  equation_hunt: Object.freeze({
    key: "equation_hunt",
    createPuzzle: () => generateEquationHuntPuzzle(),
    validateAnswer: (puzzle, answer) => validateEquationHuntChallengeAnswer(puzzle, answer),
  }),
  digit_attack: Object.freeze({
    key: "digit_attack",
    createPuzzle: () => generateDigitAttackPuzzle(),
    // 20 doğru temas kazanma; üçüncü yanlış temas geçerli bir mağlubiyet gönderimidir.
    validateAnswer: (puzzle, answer) => validateDigitAttackChallengeAnswer(puzzle, answer),
    isWinningAnswer: (puzzle, answer) => digitAttackAnswerIsWinning(puzzle, answer),
  }),
  shortest_path: Object.freeze({
    key: "shortest_path",
    createPuzzle: () => generateShortestPathPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteShortestPathAnswer(puzzle, answer)
      : validateShortestPathChallengeAnswer(puzzle, answer),
    isWinningAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? infiniteShortestPathAnswerIsWinning(puzzle, answer)
      : shortestPathAnswerIsWinning(puzzle, answer),
  }),
  consecutive: Object.freeze({
    key: "consecutive",
    createPuzzle: () => generateConsecutivePuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteConsecutiveAnswer(puzzle, answer)
      : validateConsecutiveChallengeAnswer(puzzle, answer),
  }),
  merge_5120: Object.freeze({
    key: "merge_5120",
    createPuzzle: () => generateMerge5120Puzzle(),
    validateAnswer: (puzzle, answer) => validateMerge5120Answer(puzzle, answer),
    isWinningAnswer: (puzzle, answer) => merge5120AnswerIsWinning(puzzle, answer),
  }),
  number_puzzle: Object.freeze({
    key: "number_puzzle",
    createPuzzle: () => generateNumberPuzzle(),
    validateAnswer: (puzzle, answer) => validateNumberPuzzleAnswer(puzzle, answer),
  }),
  sudoku: Object.freeze({
    key: "sudoku",
    createPuzzle: () => generateSudokuPuzzle(),
    validateAnswer: (puzzle, answer) => Number(puzzle?.infiniteStage || 0) > 0
      ? validateInfiniteSudokuAnswer(puzzle, answer)
      : validateSudokuAnswer(puzzle, answer),
  }),
  nonogram: Object.freeze({
    key: "nonogram",
    createPuzzle: () => generateNonogramPuzzle(),
    validateAnswer: (puzzle, answer) => validateNonogramAnswer(puzzle, answer),
  }),
  result_find: Object.freeze({
    key: "result_find",
    createPuzzle: () => generateResultFindPuzzle(),
    validateAnswer: (puzzle, answer) => validateResultFindAnswer(puzzle, answer),
  }),
});

// Yeni oyun eklendiğinde eksik handler veya anahtar sessizce yayına çıkmasın.
for (const [key, definition] of Object.entries(GAME_DEFINITIONS)) {
  if (definition.key !== key || !Object.prototype.hasOwnProperty.call(GAME_HANDLERS, key) ||
      GAME_HANDLERS[key].key !== key || typeof GAME_HANDLERS[key].createPuzzle !== "function" ||
      typeof GAME_HANDLERS[key].validateAnswer !== "function") {
    throw new Error(`Oyun katalog/handler uyumsuzluğu: ${key}`);
  }
}
for (const key of Object.keys(GAME_HANDLERS)) {
  if (!Object.prototype.hasOwnProperty.call(GAME_DEFINITIONS, key)) throw new Error(`Tanımsız oyun handler: ${key}`);
}

function gameHandler(value) {
  const base = normalizeBaseGameKey(value);
  const handler = GAME_HANDLERS[base];
  if (!handler) throw unsupportedGameError(base);
  return handler;
}

function validateChallengeAnswer(puzzle, numberSlotsRaw, operatorsRaw, answerRaw) {
  const answer = normalizeGameAnswer(numberSlotsRaw, operatorsRaw, answerRaw);
  return gameHandler(puzzle?.gameKey).validateAnswer(puzzle, answer);
}

function challengeAnswerIsWinning(puzzle, numberSlotsRaw, operatorsRaw, answerRaw) {
  const answer = normalizeGameAnswer(numberSlotsRaw, operatorsRaw, answerRaw);
  const handler = gameHandler(puzzle?.gameKey);
  if (!handler.validateAnswer(puzzle, answer)) return false;
  return typeof handler.isWinningAnswer === "function"
    ? handler.isWinningAnswer(puzzle, answer) === true
    : true;
}

async function ensureAuthenticatedPlayer(client, playerId) {
  // Oyun satırları artık önceden oluşturulmaz. Hesabın ortak satırları varsa kullanıcı hazırdır.
  const existing = await client.query(
    `SELECT 1
     FROM players pl
     JOIN player_progress p ON p.player_id = pl.player_id
     WHERE pl.player_id = $1
     LIMIT 1`,
    [playerId]
  );
  if (existing.rowCount > 0) return false;

  const fallbackUsername = `Oyuncu_${String(playerId).slice(-8)}`;
  await client.query(
    `INSERT INTO players (player_id, username, country, created_at, updated_at)
     VALUES ($1, $2, 'TR', NOW(), NOW())
     ON CONFLICT (player_id) DO NOTHING`,
    [playerId, fallbackUsername]
  );
  await client.query(
    `INSERT INTO player_progress (player_id, total_xp, updated_at)
     VALUES ($1, 0, NOW())
     ON CONFLICT (player_id) DO NOTHING`,
    [playerId]
  );
  return true;
}

function normalizeGameplayDeviceId(value) {
  const deviceId = safeText(value, "", 128);
  return /^device_[a-f0-9]{32}$/i.test(deviceId) ? deviceId.toLowerCase() : "";
}

function normalizeGameplaySessionId(value) {
  const sessionId = safeText(value, "", 128);
  return /^[a-f0-9-]{20,128}$/i.test(sessionId) ? sessionId.toLowerCase() : "";
}

function gameplaySessionIdFromRequest(req) {
  return normalizeGameplaySessionId(req.headers["x-game-session-id"]);
}

async function readAndMaybeRenewGameplaySession(queryable, playerId, sessionId) {
  // Tek SQL statement: normalde yalnız SELECT sonucu döner. Session bitmeye yaklaştığında ve
  // zaten gerçek bir authoritative istek gelmişken expiry seyrek olarak yenilenir. Böylece
  // heartbeat/polling yoktur; PostgreSQL yazımı varsayılan 30 dk TTL'de en fazla yaklaşık
  // 20 dakikada bir ve yalnız aktif trafik varsa gerçekleşir.
  return queryable.query(
    `WITH renewed AS (
       UPDATE player_game_sessions
       SET expires_at = NOW() + ($3::integer * INTERVAL '1 second')
       WHERE player_id = $1
         AND session_id = $2
         AND expires_at > NOW()
         AND expires_at <= NOW() + ($4::integer * INTERVAL '1 second')
       RETURNING session_id, device_id, game_key, created_at, expires_at, protocol_version
     ), current_session AS (
       SELECT session_id, device_id, game_key, created_at, expires_at, protocol_version
       FROM player_game_sessions
       WHERE player_id = $1
         AND session_id = $2
         AND expires_at > NOW()
         AND NOT EXISTS (SELECT 1 FROM renewed)
     )
     SELECT * FROM renewed
     UNION ALL
     SELECT * FROM current_session
     LIMIT 1`,
    [playerId, sessionId, GAMEPLAY_SESSION_ACTIVE_TTL_SECONDS, GAMEPLAY_SESSION_RENEW_BEFORE_SECONDS]
  );
}

async function requireGameplaySession(req, res, next) {
  if (!requireDatabase(res)) return;
  const sessionId = gameplaySessionIdFromRequest(req);
  if (!sessionId) {
    res.status(409).json({
      ok: false,
      code: "GAME_SESSION_REQUIRED",
      message: "Oyunu başlatmak için aktif cihaz oyun oturumu gerekli.",
    });
    return;
  }

  try {
    const result = await readAndMaybeRenewGameplaySession(pool, req.auth.sub, sessionId);
    if (result.rowCount === 0) {
      res.status(409).json({
        ok: false,
        code: "GAME_SESSION_REPLACED",
        message: "Bu oyun oturumu artık aktif değil veya aynı cihazdaki daha yeni bir oturum tarafından değiştirildi.",
      });
      return;
    }
    req.gameplaySession = result.rows[0];
    next();
  } catch (error) {
    console.error("gameplay session middleware error:", error);
    res.status(500).json({
      ok: false,
      code: "GAME_SESSION_ERROR",
      message: "Oyun cihaz oturumu doğrulanamadı.",
    });
  }
}

async function socketHasActiveGameplaySession(socket, playerId, errorEvent = "match_error") {
  if (!pool) {
    socket.emit(errorEvent, { code: "DATABASE_REQUIRED", message: "Sunucu veritabanı hazır değil." });
    return false;
  }
  const sessionId = normalizeGameplaySessionId(socket.data?.gameSessionId);
  if (!sessionId) {
    socket.emit(errorEvent, {
      code: "GAME_SESSION_REQUIRED",
      message: "Bu cihaz için aktif oyun oturumu bulunamadı.",
    });
    return false;
  }
  try {
    const result = await readAndMaybeRenewGameplaySession(pool, playerId, sessionId);
    if (result.rowCount === 0) {
      socket.emit(errorEvent, {
        code: "GAME_SESSION_REPLACED",
        message: "Oyun oturumunuz artık aktif değil veya aynı cihazdaki daha yeni bir oturum tarafından değiştirildi.",
      });
      return false;
    }
    return true;
  } catch (error) {
    console.error("socket gameplay session check error:", error);
    socket.emit(errorEvent, { code: "GAME_SESSION_ERROR", message: "Oyun oturumu doğrulanamadı." });
    return false;
  }
}


function normalizeGuestId(value) {
  const guestId = safeText(value, "", 64).toLowerCase();
  return /^guest_[a-f0-9]{32}$/.test(guestId) ? guestId : "";
}

function normalizeGuestSecret(value) {
  const secret = safeText(value, "", 128).toLowerCase();
  return /^[a-f0-9]{64}$/.test(secret) ? secret : "";
}

function hashGuestSecret(secret) {
  if (!SESSION_SECRET) throw new Error("SESSION_SECRET tanımlı değil.");
  return crypto.createHmac("sha256", SESSION_SECRET).update(String(secret)).digest("hex");
}

function constantTimeHexEquals(left, right) {
  try {
    const leftBuffer = Buffer.from(String(left || ""), "hex");
    const rightBuffer = Buffer.from(String(right || ""), "hex");
    return leftBuffer.length > 0 &&
      leftBuffer.length === rightBuffer.length &&
      crypto.timingSafeEqual(leftBuffer, rightBuffer);
  } catch (_) {
    return false;
  }
}

async function authenticateGuestPlayer(client, guestIdRaw, guestSecretRaw) {
  const guestId = normalizeGuestId(guestIdRaw);
  const guestSecret = normalizeGuestSecret(guestSecretRaw);
  if (!guestId || !guestSecret) {
    const error = new Error("Geçerli misafir kimliği gerekli.");
    error.statusCode = 400;
    throw error;
  }

  const expectedHash = hashGuestSecret(guestSecret);
  let credential = await client.query(
    `SELECT guest_id, secret_hash, linked_player_id, updated_at
     FROM guest_credentials
     WHERE guest_id = $1
     FOR UPDATE`,
    [guestId]
  );

  if (credential.rowCount === 0) {
    await ensureAuthenticatedPlayer(client, guestId);
    await client.query(
      `INSERT INTO guest_credentials (guest_id, secret_hash, created_at, updated_at)
       VALUES ($1, $2, NOW(), NOW())
       ON CONFLICT (guest_id) DO NOTHING`,
      [guestId, expectedHash]
    );
    credential = await client.query(
      `SELECT guest_id, secret_hash, linked_player_id, updated_at
       FROM guest_credentials
       WHERE guest_id = $1
       FOR UPDATE`,
      [guestId]
    );
  }

  const row = credential.rows[0];
  if (!row || !constantTimeHexEquals(row.secret_hash, expectedHash)) {
    const error = new Error("Misafir kimliği doğrulanamadı.");
    error.statusCode = 401;
    throw error;
  }

  // 90 günlük pasif hesap temizliği için last-activity gerekir; fakat her açılışta WAL üretmemek için
  // credential timestamp'i en fazla haftada bir yenilenir. Skor/progress/görev/challenge güncellemeleri
  // zaten kendi updated_at alanlarıyla daha yeni etkinliği ayrıca korur.
  const lastGuestTouch = new Date(row.updated_at || 0).getTime();
  if (!row.linked_player_id && Date.now() - lastGuestTouch >= GUEST_ACTIVITY_TOUCH_MS) {
    await client.query(
      `UPDATE guest_credentials SET updated_at = NOW()
       WHERE guest_id = $1 AND updated_at < NOW() - ($2::integer * INTERVAL '1 day')`,
      [guestId, GUEST_ACTIVITY_TOUCH_DAYS]
    );
  }

  if (row.linked_player_id) {
    // Guest sırrı, PGS hesabı bağlandıktan sonra kalıcı alternatif giriş anahtarı olarak kullanılamaz.
    const error = new Error("Bu misafir hesabı Play Games hesabına bağlandı. Play Games ile tekrar oturum açın.");
    error.statusCode = 409;
    error.publicCode = "GUEST_ALREADY_LINKED";
    throw error;
  }

  await ensureAuthenticatedPlayer(client, guestId);
  // Son-görülme yazımı yukarıda haftalık eşikle sınırlandığı için her token yenilemede WAL üretilmez.
  return guestId;
}

async function migrateGuestPlayerToPlayGames(client, guestIdRaw, guestSecretRaw, playGamesPlayerId) {
  const guestId = normalizeGuestId(guestIdRaw);
  const guestSecret = normalizeGuestSecret(guestSecretRaw);
  if (!guestId || !guestSecret || !playGamesPlayerId || guestId === playGamesPlayerId) {
    return { migrated: false, reason: "NO_GUEST" };
  }

  const credentialResult = await client.query(
    `SELECT guest_id, secret_hash, linked_player_id, updated_at
     FROM guest_credentials
     WHERE guest_id = $1
     FOR UPDATE`,
    [guestId]
  );
  const credential = credentialResult.rows[0];
  if (!credential) return { migrated: false, reason: "GUEST_NOT_ON_SERVER" };

  const expectedHash = hashGuestSecret(guestSecret);
  if (!constantTimeHexEquals(credential.secret_hash, expectedHash)) {
    return { migrated: false, reason: "GUEST_SECRET_MISMATCH" };
  }

  if (credential.linked_player_id) {
    return {
      migrated: credential.linked_player_id === playGamesPlayerId,
      reason: credential.linked_player_id === playGamesPlayerId ? "ALREADY_LINKED" : "LINKED_TO_OTHER_ACCOUNT",
    };
  }

  await ensureAuthenticatedPlayer(client, playGamesPlayerId);
  const guestPlayer = await client.query(
    `SELECT player_id FROM players WHERE player_id = $1 FOR UPDATE`,
    [guestId]
  );

  // Silinmiş/boş guest kimliği hedef hesabın tek migration hakkını tüketmez.
  if (guestPlayer.rowCount === 0) {
    return { migrated: false, reason: "EMPTY_GUEST_NOT_MIGRATED" };
  }

  // Hedef Play Games hesabı ve kaynak guest için tek kullanımlık migration slotunu atomik olarak al.
  // Aynı anda iki istek gelse bile PRIMARY KEY/UNIQUE + ON CONFLICT yalnız birinin ilerlemesini sağlar.
  const migrationClaim = await client.query(
    `INSERT INTO play_games_guest_migrations (target_player_id, guest_id, migrated_at)
     VALUES ($1, $2, NOW())
     ON CONFLICT DO NOTHING
     RETURNING target_player_id, guest_id`,
    [playGamesPlayerId, guestId]
  );

  if (migrationClaim.rowCount === 0) {
    const existingTarget = await client.query(
      `SELECT guest_id FROM play_games_guest_migrations WHERE target_player_id = $1`,
      [playGamesPlayerId]
    );
    if (existingTarget.rowCount > 0) {
      const existingGuestId = String(existingTarget.rows[0]?.guest_id || "");
      return {
        migrated: existingGuestId === guestId,
        reason: existingGuestId === guestId ? "ALREADY_MIGRATED" : "TARGET_ALREADY_MIGRATED",
      };
    }

    const existingGuest = await client.query(
      `SELECT target_player_id FROM play_games_guest_migrations WHERE guest_id = $1`,
      [guestId]
    );
    if (existingGuest.rowCount > 0) {
      return { migrated: false, reason: "GUEST_ALREADY_MIGRATED" };
    }

    return { migrated: false, reason: "MIGRATION_CONFLICT" };
  }

  // Kullanıcı tarafından seçilmiş misafir profilini, PGS hedefinde henüz kullanıcı adı
  // belirlenmediyse taşı. PGS tarafında zaten kullanıcı tarafından belirlenmiş profil varsa onu koru.
  await client.query(
    `UPDATE players AS target
     SET username = CASE
           WHEN NOT target.username_user_set AND guest.username_user_set THEN guest.username
           ELSE target.username
         END,
         country = CASE
           WHEN NOT target.username_user_set AND guest.username_user_set THEN guest.country
           ELSE target.country
         END,
         username_user_set = target.username_user_set OR guest.username_user_set,
         username_change_count = GREATEST(target.username_change_count, guest.username_change_count),
         username_last_changed_at = GREATEST(target.username_last_changed_at, guest.username_last_changed_at),
         updated_at = NOW()
     FROM players AS guest
     WHERE target.player_id = $2 AND guest.player_id = $1`,
    [guestId, playGamesPlayerId]
  );

  // Guest -> Play Games aktarımında yalnız ortak kaynaklar ve gerçekten var olan oyun satırları
  // birleştirilir. Oynanmamış oyunlar için yeni player_game_progress satırı oluşturulmaz.
  const migrationMonthKey = currentMonthKey();
  const todayKey = currentUtcDayKey();
  await client.query(
    `UPDATE player_progress
     SET hundred_daily_key = $2,
         hundred_daily_base_used_count = CASE WHEN hundred_daily_key = $2 THEN hundred_daily_base_used_count ELSE 0 END,
         hundred_daily_ad_used = CASE WHEN hundred_daily_key = $2 THEN hundred_daily_ad_used ELSE FALSE END,
         hundred_rewarded_rights = CASE WHEN hundred_daily_key = $2 THEN hundred_rewarded_rights ELSE 0 END,
         updated_at = NOW()
     WHERE player_id = ANY($1::text[])`,
    [[guestId, playGamesPlayerId], todayKey]
  );

  await client.query(
    `UPDATE player_progress AS target
     SET total_xp = LEAST(target.total_xp::bigint + guest.total_xp::bigint, 2000000000)::integer,
         tournament_tickets = LEAST(target.tournament_tickets::bigint + guest.tournament_tickets::bigint, 9999)::integer,
         tournament_reward_day_key = GREATEST(target.tournament_reward_day_key, guest.tournament_reward_day_key),
         tournament_rewarded_tickets_today = LEAST(target.tournament_rewarded_tickets_today + guest.tournament_rewarded_tickets_today, 15),
         hundred_daily_key = GREATEST(target.hundred_daily_key, guest.hundred_daily_key),
         hundred_daily_base_used_count = GREATEST(target.hundred_daily_base_used_count, guest.hundred_daily_base_used_count),
         hundred_daily_ad_used = target.hundred_daily_ad_used OR guest.hundred_daily_ad_used,
         hundred_rewarded_rights = GREATEST(target.hundred_rewarded_rights, guest.hundred_rewarded_rights),
         game_rights = GREATEST(target.game_rights, guest.game_rights),
         game_rights_refill_at = LEAST(target.game_rights_refill_at, guest.game_rights_refill_at),
         diamond_balance = LEAST(target.diamond_balance::bigint + guest.diamond_balance::bigint, 2000000000)::integer,
         level_reward_claimed_through = GREATEST(target.level_reward_claimed_through, guest.level_reward_claimed_through),
         updated_at = NOW()
     FROM player_progress AS guest
     WHERE target.player_id = $2 AND guest.player_id = $1`,
    [guestId, playGamesPlayerId]
  );

  await client.query(
    `INSERT INTO player_game_progress (
       player_id, game_key, general_score, infinite_score,
       monthly_key, monthly_general_score, monthly_infinite_score,
       infinite_run_score, infinite_next_stage,
       tournament_stage, tournament_rights, tournament_bank, tournament_completed,
       tournament_entry_active, hundred_active, hundred_stage,
       two_player_finish_count, two_player_finish_total_ms,
       two_player_score_count, two_player_score_total, bot_timing_game_count, has_played, updated_at
     )
     SELECT $2, game_key, general_score, infinite_score,
            monthly_key, monthly_general_score, monthly_infinite_score,
            infinite_run_score, infinite_next_stage,
            tournament_stage, tournament_rights, tournament_bank, tournament_completed,
            tournament_entry_active, hundred_active, hundred_stage,
            two_player_finish_count, two_player_finish_total_ms,
            two_player_score_count, two_player_score_total, bot_timing_game_count, has_played, NOW()
     FROM player_game_progress
     WHERE player_id = $1
     ON CONFLICT (player_id, game_key) DO UPDATE SET
       general_score = LEAST(
         GREATEST(0::numeric, player_game_progress.general_score::numeric + EXCLUDED.general_score::numeric - $4::numeric),
         9223372036854775807::numeric
       )::bigint,
       infinite_score = GREATEST(player_game_progress.infinite_score, EXCLUDED.infinite_score),
       monthly_general_score = LEAST(
         GREATEST(
           0::numeric,
           (CASE WHEN player_game_progress.monthly_key = $3 THEN player_game_progress.monthly_general_score ELSE 0 END)::numeric +
           (CASE WHEN EXCLUDED.monthly_key = $3 THEN EXCLUDED.monthly_general_score ELSE 0 END)::numeric -
           (CASE WHEN player_game_progress.monthly_key = $3 AND EXCLUDED.monthly_key = $3 THEN $4::numeric ELSE 0::numeric END)
         ),
         9223372036854775807::numeric
       )::bigint,
       monthly_infinite_score = GREATEST(
         CASE WHEN player_game_progress.monthly_key = $3 THEN player_game_progress.monthly_infinite_score ELSE 0 END,
         CASE WHEN EXCLUDED.monthly_key = $3 THEN EXCLUDED.monthly_infinite_score ELSE 0 END
       ),
       monthly_key = $3,
       infinite_run_score = GREATEST(player_game_progress.infinite_run_score, EXCLUDED.infinite_run_score),
       infinite_next_stage = GREATEST(player_game_progress.infinite_next_stage, EXCLUDED.infinite_next_stage),
       tournament_stage = GREATEST(player_game_progress.tournament_stage, EXCLUDED.tournament_stage),
       tournament_rights = GREATEST(player_game_progress.tournament_rights, EXCLUDED.tournament_rights),
       tournament_bank = GREATEST(player_game_progress.tournament_bank, EXCLUDED.tournament_bank),
       tournament_completed = player_game_progress.tournament_completed OR EXCLUDED.tournament_completed,
       tournament_entry_active = player_game_progress.tournament_entry_active OR EXCLUDED.tournament_entry_active,
       hundred_active = player_game_progress.hundred_active OR EXCLUDED.hundred_active,
       hundred_stage = GREATEST(player_game_progress.hundred_stage, EXCLUDED.hundred_stage),
       two_player_finish_count = LEAST(player_game_progress.two_player_finish_count::bigint + EXCLUDED.two_player_finish_count::bigint, 2000000000)::integer,
       two_player_finish_total_ms = LEAST(player_game_progress.two_player_finish_total_ms + EXCLUDED.two_player_finish_total_ms, 9223372036854775807::bigint),
       two_player_score_count = LEAST(player_game_progress.two_player_score_count::bigint + EXCLUDED.two_player_score_count::bigint, 2000000000)::integer,
       two_player_score_total = LEAST(player_game_progress.two_player_score_total + EXCLUDED.two_player_score_total, 9223372036854775807::bigint),
       bot_timing_game_count = LEAST(player_game_progress.bot_timing_game_count::bigint + EXCLUDED.bot_timing_game_count::bigint, 2000000000)::integer,
       has_played = player_game_progress.has_played OR EXCLUDED.has_played,
       updated_at = NOW()`,
    [guestId, playGamesPlayerId, migrationMonthKey, INITIAL_PER_GAME_SCORE]
  );

  // Tamamlanmamış güvenli challenge'lar ve görev geçmişleri de hedef hesaba bağlanır.
  await client.query(
    `UPDATE secure_game_challenges SET player_id = $2 WHERE player_id = $1`,
    [guestId, playGamesPlayerId]
  );

  // Yeni aggregate görev durumunu da PGS hesabına birleştir. Eski ham event'ler helper içinde
  // yalnızca bir kez içeri alınır; bundan sonra geçmiş taraması yapılmaz.
  await mergeTaskAggregateStateForGuest(client, guestId, playGamesPlayerId);

  // Kopyalama tamamlandıktan sonra eski guest player satırı silinir; FK'li eski satırlar cascade olur.
  await client.query(`DELETE FROM players WHERE player_id = $1`, [guestId]);
  await client.query(
    `UPDATE guest_credentials
     SET linked_player_id = $2, linked_at = NOW(), updated_at = NOW()
     WHERE guest_id = $1`,
    [guestId, playGamesPlayerId]
  );

  return { migrated: true, reason: "MIGRATED" };
}

async function applyAuthoritativeScoreDelta(playerId, generalDelta, infiniteDelta, xpDelta, gameKey = "target_number") {
  if (!pool || !playerId) return null;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    // Gerçek zamanlı oda katılımcısı odaya alınmadan önce imzalı session token ve
    // gameplay sessionId doğrulanır; oyuncunun DB satırları da o aşamada garanti edilir.
    // Buradaki ikinci ensureAuthenticatedPlayer() her ödülde gereksiz bir SELECT idi.
    const baseGameKey = normalizeBaseGameKey(gameKey);
    if (Number(generalDelta || 0) !== 0) {
      await applyGameGeneralScoreDeltaInTransaction(client, playerId, baseGameKey, generalDelta);
    }
    if (Number(infiniteDelta || 0) > 0) {
      const progress = await readPlayerGameProgress(client, playerId, baseGameKey, true);
      const currentInfinite = safeScoreNumber(progress.row?.infinite_score);
      await applyGameInfiniteHighScoreInTransaction(
        client, playerId, baseGameKey, Math.min(MAX_SAFE_SCORE, currentInfinite + Number(infiniteDelta || 0))
      );
    }
    await client.query(
      `UPDATE player_progress SET
         total_xp = GREATEST(0, LEAST(total_xp + $2, 2000000000)),
         updated_at = NOW()
       WHERE player_id = $1`,
      [playerId, xpDelta]
    );
    const state = await readAuthoritativePlayerState(client, playerId, normalizeBaseGameKey(gameKey));
    await client.query("COMMIT");
    return {
      ...state,
      generalDelta,
      infiniteDelta,
      xpDelta,
    };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function recordRealtimeRoomTasksInTransaction(client, room, realWinner, realLoser) {
  const sourceKey = `room:${room.roomId}`;
  const gameKey = normalizeBaseGameKey(room.gameKey);
  if (realWinner) {
    await recordTaskEventInTransaction(client, {
      playerId: realWinner.playerId,
      sourceKey,
      eventType: "game",
      gameKey,
      multiplayer: true,
      won: true,
      playerAlreadyEnsured: true,
    });
  }
  if (realLoser) {
    await recordTaskEventInTransaction(client, {
      playerId: realLoser.playerId,
      sourceKey,
      eventType: "game",
      gameKey,
      multiplayer: true,
      won: false,
      playerAlreadyEnsured: true,
    });
  }
}

function safeTwoPlayerFinishSampleMs(elapsedMs, roundCountValue = 1, gameKey = "target_number") {
  const parsedElapsedMs = Number(elapsedMs);
  if (!Number.isFinite(parsedElapsedMs) || parsedElapsedMs <= 0) return null;
  const roundCount = normalizeRoundCount(roundCountValue);
  const roundLimitMs = gameDefinition(gameKey).roundDurationMs;
  return Math.max(1, Math.min(Math.floor(parsedElapsedMs / roundCount), roundLimitMs));
}

async function applyNormalRealtimeRewardsBatchInTransaction(client, room, realWinner, realLoser) {
  const reward = Math.max(minimumTwoPlayerStake(room.difficulty), Number(room.stakePoints || 0));
  const winnerXp = 20;
  const baseGameKey = normalizeBaseGameKey(room.gameKey);
  const entries = [];
  if (realWinner) {
    entries.push({
      playerId: realWinner.playerId,
      generalDelta: reward,
      xpDelta: winnerXp,
      homeWinDelta: 0,
      finishSampleMs: isRealtimeScoreBasedGameKey(room.gameKey) ||
        (["shortest_path", "digit_attack", "number_route"].includes(baseGameKey) &&
          realWinner.wonRoundBecauseOpponentWrongAnswer === true)
        ? null
        : safeTwoPlayerFinishSampleMs(realWinner.totalElapsedMs, room.roundCount, room.gameKey),
    });
  }
  if (realLoser) {
    entries.push({
      playerId: realLoser.playerId,
      generalDelta: -reward,
      xpDelta: 0,
      homeWinDelta: 0,
      finishSampleMs: null,
    });
  }
  if (entries.length === 0) return { reward, winnerXp };

  for (const item of entries) {
    await ensurePlayerGameProgress(client, item.playerId, baseGameKey);
  }

  const monthKey = currentMonthKey();
  await client.query(
    `WITH changes AS (
       SELECT * FROM UNNEST(
         $1::text[], $2::bigint[], $3::integer[], $4::integer[], $5::bigint[]
       ) AS c(player_id, general_delta, xp_delta, home_win_delta, finish_sample_ms)
     )
     UPDATE player_game_progress AS gp
     SET general_score = LEAST(
           9223372036854775807::numeric,
           GREATEST(0::numeric, gp.general_score::numeric + c.general_delta::numeric)
         )::bigint,
         monthly_general_score = CASE
           WHEN gp.monthly_key = $7 THEN
             LEAST(
               9223372036854775807::numeric,
               GREATEST(0::numeric, gp.monthly_general_score::numeric + c.general_delta::numeric)
             )::bigint
           ELSE LEAST(
             9223372036854775807::numeric,
             GREATEST(0::numeric, c.general_delta::numeric)
           )::bigint
         END,
         monthly_infinite_score = CASE WHEN gp.monthly_key = $7 THEN gp.monthly_infinite_score ELSE 0 END,
         monthly_key = $7,
         two_player_finish_count = LEAST(
           gp.two_player_finish_count + CASE WHEN c.finish_sample_ms IS NULL THEN 0 ELSE 1 END,
           2000000000
         ),
         two_player_finish_total_ms = LEAST(
           gp.two_player_finish_total_ms + COALESCE(c.finish_sample_ms, 0),
           9223372036854775807::bigint
         ),
         updated_at = NOW()
     FROM changes c
     WHERE gp.player_id = c.player_id AND gp.game_key = $6`,
    [
      entries.map((item) => item.playerId),
      entries.map((item) => item.generalDelta),
      entries.map((item) => item.xpDelta),
      entries.map((item) => item.homeWinDelta),
      entries.map((item) => item.finishSampleMs),
      baseGameKey,
      monthKey,
    ]
  );

  await client.query(
    `WITH changes AS (
       SELECT * FROM UNNEST(
         $1::text[], $2::integer[]
       ) AS c(player_id, xp_delta)
     )
     UPDATE player_progress AS p
     SET total_xp = LEAST(p.total_xp + c.xp_delta, 2000000000),
         updated_at = NOW()
     FROM changes c
     WHERE p.player_id = c.player_id
       AND c.xp_delta <> 0`,
    [
      entries.map((item) => item.playerId),
      entries.map((item) => item.xpDelta),
    ]
  );

  return { reward, winnerXp };
}

async function settleNormalRealtimeRoom(room, realWinner, realLoser) {
  if (!pool) return { winnerState: null, loserState: null };
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (realWinner) await markGamePlayedInTransaction(client, realWinner.playerId, room.gameKey);
    if (realLoser) await markGamePlayedInTransaction(client, realLoser.playerId, room.gameKey);
    const { reward, winnerXp } = await applyNormalRealtimeRewardsBatchInTransaction(
      client, room, realWinner, realLoser
    );

    // Görev event'i de artık oyuncu başına SELECT+full-JSON UPSERT değil tek targeted UPSERT'tir.
    await recordRealtimeRoomTasksInTransaction(client, room, realWinner, realLoser);

    const winnerState = realWinner
      ? { ...(await readAuthoritativePlayerState(client, realWinner.playerId, normalizeBaseGameKey(room.gameKey))), generalDelta: reward, infiniteDelta: 0, xpDelta: winnerXp }
      : null;
    const loserState = realLoser
      ? { ...(await readAuthoritativePlayerState(client, realLoser.playerId, normalizeBaseGameKey(room.gameKey))), generalDelta: -reward, infiniteDelta: 0, xpDelta: 0 }
      : null;

    await client.query('COMMIT');
    return { winnerState, loserState };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

async function settleTournamentRealtimeRoom(room, realWinner, realLoser) {
  if (!pool) return { winnerState: null, loserState: null };
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    if (realWinner) await markGamePlayedInTransaction(client, realWinner.playerId, room.gameKey);
    if (realLoser) await markGamePlayedInTransaction(client, realLoser.playerId, room.gameKey);
    const winnerState = realWinner
      ? await applyTournamentOutcomeInTransaction(client, realWinner.playerId, true, realWinner.tournamentStage, normalizeBaseGameKey(room.gameKey), true)
      : null;
    const loserState = realLoser
      ? await applyTournamentOutcomeInTransaction(client, realLoser.playerId, false, realLoser.tournamentStage, normalizeBaseGameKey(room.gameKey), true)
      : null;
    await recordRealtimeRoomTasksInTransaction(client, room, realWinner, realLoser);
    await client.query("COMMIT");
    return { winnerState, loserState };
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function settleFriendRoomTasks(room, realWinner, realLoser) {
  if (!pool || (!realWinner && !realLoser)) return;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    if (realWinner) await markGamePlayedInTransaction(client, realWinner.playerId, room.gameKey);
    if (realLoser) await markGamePlayedInTransaction(client, realLoser.playerId, room.gameKey);
    await recordRealtimeRoomTasksInTransaction(client, room, realWinner, realLoser);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function awardRealtimeRoom(room, winner, loser) {
  if (!room) return null;

  // Aynı oda sonucu birden fazla olaydan (disconnect timeout, "Hayır", cancel vb.)
  // aynı anda kesinleşebilir. İlk çağrının DB transaction'ı bitmeden yalnız awardedAt'a
  // bakıp ikinci çağrının eski puanı okumasını engelle: herkes aynı promise'i beklesin.
  if (room.awardPromise) return await room.awardPromise;
  if (room.awardedAt && room.awardResult) return room.awardResult;
  if (room.awardedAt && !room.awardResult) {
    // Eski/yarım kalmış oda state'i için authoritative okuma yolu çağıran endpointte yapılır.
    return null;
  }

  room.awardedAt = Date.now();
  room.awardPromise = (async () => {
    const realWinner = winner && !winner.isBot ? winner : null;
    const realLoser = loser && !loser.isBot ? loser : null;

    if (room.isFriend) {
      await settleFriendRoomTasks(room, realWinner, realLoser);
      return { winnerState: null, loserState: null };
    }

    if (String(room.gameKey || "").endsWith("_tournament")) {
      const { winnerState, loserState } = await settleTournamentRealtimeRoom(room, realWinner, realLoser);
      const winnerSocket = realWinner?.socketId ? io.sockets.sockets.get(realWinner.socketId) : null;
      const loserSocket = realLoser?.socketId ? io.sockets.sockets.get(realLoser.socketId) : null;
      if (winnerSocket && winnerState) winnerSocket.emit("authoritative_tournament", winnerState);
      if (loserSocket && loserState) loserSocket.emit("authoritative_tournament", loserState);
      return { winnerState, loserState };
    }

    if (String(room.gameKey || "").endsWith("_hundred")) {
      return { winnerState: null, loserState: null };
    }

    const { winnerState, loserState } = await settleNormalRealtimeRoom(room, realWinner, realLoser);
    const winnerSocket = realWinner?.socketId ? io.sockets.sockets.get(realWinner.socketId) : null;
    const loserSocket = realLoser?.socketId ? io.sockets.sockets.get(realLoser.socketId) : null;
    if (winnerSocket && winnerState) winnerSocket.emit("authoritative_reward", winnerState);
    if (loserSocket && loserState) loserSocket.emit("authoritative_reward", loserState);
    return { winnerState, loserState };
  })();

  try {
    const result = await room.awardPromise;
    room.awardResult = result;
    return result;
  } catch (error) {
    // Transaction başarısız olduysa sonraki çağrı yeniden deneyebilsin.
    room.awardedAt = null;
    room.awardPromise = null;
    room.awardResult = null;
    throw error;
  }
}

app.post("/auth/guest", guestAuthRateLimit, async (req, res) => {
  if (!requireDatabase(res)) return;
  const guestId = normalizeGuestId(req.body.guestId);
  const guestSecret = normalizeGuestSecret(req.body.guestSecret);
  if (!guestId || !guestSecret) {
    res.status(400).json({ ok: false, code: "INVALID_GUEST", message: "Geçerli misafir kimliği gerekli." });
    return;
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const playerId = await authenticateGuestPlayer(client, guestId, guestSecret);
    await client.query("COMMIT");
    const sessionToken = createSessionToken(playerId);
    res.json({
      ok: true,
      playerId,
      guest: playerId.startsWith("guest_"),
      sessionToken,
      expiresAtMillis: Date.now() + SESSION_TTL_SECONDS * 1000,
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("guest auth error:", error.message);
    res.status(Number(error.statusCode || 500)).json({
      ok: false,
      code: "GUEST_AUTH_FAILED",
      message: error.statusCode === 401 ? "Misafir kimliği doğrulanamadı." : "Misafir oturumu kurulamadı.",
    });
  } finally {
    client.release();
  }
});

app.post("/auth/play-games", playGamesAuthRateLimit, async (req, res) => {
  const authCode = safeText(req.body.authCode, "", 4096);
  const guestId = normalizeGuestId(req.body.guestId);
  const guestSecret = normalizeGuestSecret(req.body.guestSecret);
  if (!authCode) {
    res.status(400).json({ ok: false, message: "Play Games yetkilendirme kodu gerekli." });
    return;
  }
  try {
    const playerId = await exchangePlayGamesAuthCode(authCode);
    let guestMigration = { migrated: false, reason: "NO_GUEST" };
    if (pool) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await ensureAuthenticatedPlayer(client, playerId);
        if (guestId && guestSecret) {
          guestMigration = await migrateGuestPlayerToPlayGames(
            client,
            guestId,
            guestSecret,
            playerId
          );
        }
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    }
    const sessionToken = createSessionToken(playerId);
    res.json({
      ok: true,
      playerId,
      sessionToken,
      guestMigrated: Boolean(guestMigration.migrated),
      guestMigrationReason: guestMigration.reason,
      expiresAtMillis: Date.now() + SESSION_TTL_SECONDS * 1000,
    });
  } catch (error) {
    console.error("play games auth error:", error.message);
    res.status(Number(error.statusCode || 401)).json({
      ok: false,
      code: "PLAY_GAMES_AUTH_FAILED",
      message: "Play Games hesabı sunucuda doğrulanamadı.",
    });
  }
});

function disconnectSupersededGameplaySockets(playerId, newestSessionId) {
  // Aynı Render instance'ındaki eski socket'i hemen kapat; DB doğrulaması yine asıl güvenlik katmanıdır.
  // Birden fazla instance olsa bile eski socket'in sonraki authoritative işlemi sessionId SELECT'inde reddedilir.
  try {
    for (const socket of io.sockets.sockets.values()) {
      if (
        socket.data?.playerId === playerId &&
        socket.data?.gameSessionId &&
        socket.data.gameSessionId !== newestSessionId
      ) {
        socket.emit("match_error", {
          code: "GAME_SESSION_REPLACED",
          message: "Bu hesapta daha yeni bir oyun oturumu açıldı.",
        });
        socket.disconnect(true);
      }
    }
  } catch (error) {
    console.error("superseded gameplay socket disconnect error:", error);
  }
}

app.post("/game-session/acquire", requireAuth, gameplayAcquireRateLimit, async (req, res) => {
  if (!requireDatabase(res)) return;
  const deviceId = normalizeGameplayDeviceId(req.body.deviceId);
  if (!deviceId) {
    res.status(400).json({
      ok: false,
      code: "DEVICE_ID_REQUIRED",
      message: "Bu cihaz için güvenli oyun kimliği oluşturulamadı.",
    });
    return;
  }
  const gameKey = normalizeBaseGameKey(req.body?.gameKey);
  const protocolVersion = Math.max(4, Math.min(100, Number(req.body.protocolVersion || 4) || 4));
  const sessionId = crypto.randomUUID
    ? crypto.randomUUID()
    : crypto.randomBytes(24).toString("hex");

  let client;
  try {
    client = await pool.connect();
    await client.query("BEGIN");

    // Hibrit kural:
    // 1) Aynı cihaz -> newest wins. Eski sessionId atomik olarak yenisiyle değiştirilir.
    // 2) Farklı cihaz + aktif session -> dokunulmaz ve yeni oyun reddedilir.
    // 3) Farklı cihaz + expired session -> yeni cihaz session'ı devralabilir.
    // ON CONFLICT ... WHERE koşulu aynı anda iki cihaz yarışsa bile yalnız bir aktif sahibi bırakır.
    const sessionResult = await client.query(
      `INSERT INTO player_game_sessions
       (player_id, session_id, device_id, game_key, created_at, expires_at, protocol_version)
       VALUES (
         $1, $2, $3, $4, NOW(),
         NOW() + ($6::integer * INTERVAL '1 second'),
         $5
       )
       ON CONFLICT (player_id) DO UPDATE SET
         session_id = EXCLUDED.session_id,
         device_id = EXCLUDED.device_id,
         game_key = EXCLUDED.game_key,
         created_at = NOW(),
         expires_at = EXCLUDED.expires_at,
         protocol_version = EXCLUDED.protocol_version
       WHERE player_game_sessions.device_id = EXCLUDED.device_id
          OR player_game_sessions.expires_at <= NOW()
       RETURNING session_id, device_id, game_key, created_at, expires_at, protocol_version`,
      [
        req.auth.sub,
        sessionId,
        deviceId,
        gameKey,
        protocolVersion,
        GAMEPLAY_SESSION_ACTIVE_TTL_SECONDS,
      ]
    );

    if (sessionResult.rowCount === 0) {
      // Bu ikinci SELECT yalnız gerçekten başka cihazda aktif oyun olduğu durumda çalışır.
      const blockingResult = await client.query(
        `SELECT game_key, created_at, expires_at
         FROM player_game_sessions
         WHERE player_id = $1 AND expires_at > NOW()
         LIMIT 1`,
        [req.auth.sub]
      );
      await client.query("COMMIT");

      const blocking = blockingResult.rows[0] || {};
      res.status(409).json({
        ok: false,
        code: "GAME_ACTIVE_ON_OTHER_DEVICE",
        message: "Şu anda başka bir cihazda oyun oynuyorsunuz. Diğer cihazdaki oyundan çıktıktan sonra tekrar deneyin.",
        activeGameKey: blocking.game_key || null,
        activeSinceMillis: blocking.created_at ? new Date(blocking.created_at).getTime() : null,
        expiresAtMillis: blocking.expires_at ? new Date(blocking.expires_at).getTime() : null,
      });
      return;
    }

    // Yeni eklenen oyunların oyuncuya özel ilerleme satırı ilk girişte hazır olsun.
    // ON CONFLICT DO NOTHING eski puanları ve istatistikleri olduğu gibi korur.
    await ensurePlayerGameProgress(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    const activeSession = sessionResult.rows[0];
    // Yalnız aynı cihazda daha eski bir socket varsa newest-wins nedeniyle kapatılır.
    // Farklı cihazdaki aktif oyun acquire aşamasında zaten reddedildiğinden burada çalınamaz.
    disconnectSupersededGameplaySockets(req.auth.sub, activeSession.session_id);
    res.json({
      ok: true,
      sessionId: activeSession.session_id,
      gameKey: activeSession.game_key,
      serverBuildId: SERVER_BUILD_ID,
      createdAtMillis: new Date(activeSession.created_at).getTime(),
      expiresAtMillis: new Date(activeSession.expires_at).getTime(),
      protocolVersion: Number(activeSession.protocol_version || 4),
      newestWins: true,
      crossDeviceActiveGameLock: true,
    });
  } catch (error) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    console.error("game-session acquire error:", { gameKey, message: error.message, code: error.code });
    res.status(500).json({ ok: false, code: "GAME_SESSION_ERROR", message: "Oyun cihaz oturumu başlatılamadı.", serverBuildId: SERVER_BUILD_ID });
  } finally {
    if (client) client.release();
  }
});


app.post("/game-session/release", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const sessionId = normalizeGameplaySessionId(req.body.sessionId);
  if (!sessionId) {
    res.json({ ok: true, released: false });
    return;
  }
  try {
    // Eski cihaz release gönderirse yeni oturumu silemez; yalnızca kendi sessionId'si eşleşirse silinir.
    const result = await pool.query(
      `DELETE FROM player_game_sessions
       WHERE player_id = $1 AND session_id = $2`,
      [req.auth.sub, sessionId]
    );
    res.json({ ok: true, released: result.rowCount > 0 });
  } catch (error) {
    console.error("game-session release error:", error);
    res.status(500).json({ ok: false, code: "GAME_SESSION_ERROR", message: "Oyun oturumu bırakılamadı." });
  }
});

app.get("/player/state", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const playerId = req.auth.sub;
  try {
    const gameKey = normalizeBaseGameKey(req.query.gameKey);
    const initialState = await readAuthoritativePlayerStateReadMostly(playerId, gameKey);
    const shouldSettleAbandonedHundred = initialState?.hundred?.active === true;
    let state = initialState;
    if (shouldSettleAbandonedHundred) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        state = await forfeitHundredRunInTransaction(client, playerId, gameKey);
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      } finally {
        client.release();
      }
    }
    // Uygulama açılışındaki /player/state isteği bütün oyunların normal puanlarını tek seferde
    // döndürür. Android bu snapshot'ı oyuncu+oyun bazlı kalıcı cache'e yazar. Bu ek sorgu yalnız
    // /player/state için çalışır; her oyun sonucu/reward cevabına 20 oyunluk yük eklenmez.
    const gameScores = await readAllGameGeneralScores(pool, playerId);
    if (state?.gameKey) gameScores[state.gameKey] = safeScoreNumber(state.generalScore);
    res.json({ ok: true, abandonedHundredSettled: shouldSettleAbandonedHundred, ...state, gameScores });
  } catch (error) {
    sendLeaderboardError(res, error, "Oyuncu durumu yüklenemedi.", "player state error:");
  }
});

const DIAMOND_SCORE_EXCHANGE_OPTIONS = new Map([
  [1, 20],
  [10, 400],
  [100, 10_000],
  [1_000, 300_000],
  [10_000, 10_000_000],
]);

app.post("/game/diamonds/score", requireAuth, challengeMutationRateLimit, async (req, res) => {
  if (!requireDatabase(res)) return;
  // İstemcinin fiyat veya puan bilgisine ASLA güvenme: sadece sunucunun
  // bilinen paket tabanı ve seçilen tam kat sayısı üzerinden ödülü hesapla.
  // Eski istemciler yalnız diamondAmount gönderir: bu durumda miktarın
  // kendisi paket tabanıdır ve eski beş seçenek aynen çalışır.
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const diamondAmount = Number(req.body.diamondAmount ?? 1);
  const packageDiamondAmount = Number(req.body.packageDiamondAmount ?? diamondAmount);
  const packPoints = DIAMOND_SCORE_EXCHANGE_OPTIONS.get(packageDiamondAmount);
  const validExchange =
    Number.isSafeInteger(diamondAmount) && diamondAmount > 0 && diamondAmount <= 2_000_000_000 &&
    Number.isSafeInteger(packageDiamondAmount) && !!packPoints &&
    diamondAmount >= packageDiamondAmount && diamondAmount % packageDiamondAmount === 0;
  if (!validExchange) {
    res.status(400).json({
      ok: false,
      code: "INVALID_DIAMOND_EXCHANGE",
      message: "Elmas miktarı seçilen paketin pozitif tam katı olmalıdır.",
    });
    return;
  }
  const packageUnits = diamondAmount / packageDiamondAmount;
  const pointsToAdd = packageUnits * packPoints;
  if (!Number.isSafeInteger(pointsToAdd) || pointsToAdd <= 0) {
    res.status(400).json({ ok: false, code: "INVALID_POINT_REWARD", message: "Puan miktarı geçersiz." });
    return;
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await ensureAuthenticatedPlayer(client, req.auth.sub);
    await ensurePlayerGameProgress(client, req.auth.sub, gameKey);
    const progress = await client.query(
      `SELECT diamond_balance FROM player_progress WHERE player_id = $1 FOR UPDATE`,
      [req.auth.sub]
    );
    const diamondBalance = Math.max(0, Number(progress.rows[0]?.diamond_balance || 0));
    if (diamondBalance < diamondAmount) {
      const error = new Error(`${diamondAmount.toLocaleString("tr-TR")} elmas gerekli.`);
      error.statusCode = 409;
      error.publicCode = "DIAMONDS_REQUIRED";
      throw error;
    }
    await client.query(
      `UPDATE player_progress
       SET diamond_balance = diamond_balance - $2, updated_at = NOW()
       WHERE player_id = $1`,
      [req.auth.sub, diamondAmount]
    );
    await applyGameGeneralScoreDeltaInTransaction(client, req.auth.sub, gameKey, pointsToAdd);
    const state = await readAuthoritativePlayerState(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    res.json({
      ok: true, ...state,
      diamondSpent: diamondAmount,
      packageDiamondAmount, packageUnits,
      pointsAdded: pointsToAdd,
    });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Elmas puana çevrilemedi.", "diamond score exchange error:");
  } finally {
    client.release();
  }
});

app.post("/game/diamonds/game-rights", requireAuth, challengeMutationRateLimit, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await ensureAuthenticatedPlayer(client, req.auth.sub);
    await ensurePlayerGameProgress(client, req.auth.sub, gameKey);
    const rights = await normalizeGameRightsInTransaction(client, req.auth.sub, true);
    if (rights.remainingRights > 0) {
      const error = new Error("Elmasla doldurma yalnız oyun hakkı bittiğinde kullanılabilir.");
      error.statusCode = 409;
      error.publicCode = "GAME_RIGHTS_NOT_EMPTY";
      throw error;
    }
    const progress = await client.query(
      `SELECT diamond_balance FROM player_progress WHERE player_id = $1 FOR UPDATE`,
      [req.auth.sub]
    );
    const diamondBalance = Math.max(0, Number(progress.rows[0]?.diamond_balance || 0));
    if (diamondBalance < 2) {
      const error = new Error("10 oyun hakkı için en az 2 elmas gerekir.");
      error.statusCode = 409;
      error.publicCode = "DIAMONDS_REQUIRED";
      throw error;
    }
    const now = Date.now();
    await client.query(
      `UPDATE player_progress
       SET diamond_balance = diamond_balance - 2,
           game_rights = $2,
           game_rights_refill_at = TO_TIMESTAMP($3 / 1000.0),
           updated_at = NOW()
       WHERE player_id = $1`,
      [req.auth.sub, GAME_RIGHT_MAX, now]
    );
    const state = await readAuthoritativePlayerState(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    res.json({ ok: true, ...state, diamondSpent: 2, rightsAdded: GAME_RIGHT_MAX });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Elmasla oyun hakkı doldurulamadı.", "diamond rights exchange error:");
  } finally {
    client.release();
  }
});

app.post("/game/hundred/start", requireAuth, challengeMutationRateLimit, requireGameplaySession, async (req, res) => {
  if (!requireDatabase(res)) return;
  const fresh = req.body.fresh === true;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const challengeId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
  const lifetimeMs = gameDefinition(gameKey).hundredStageDurationMs;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const access = await normalizeHundredDailyAccessInTransaction(client, req.auth.sub, gameKey, false);
    // normalizeHundred... aynı progress satırını FOR UPDATE ile zaten okudu/kilitledi.
    const before = {
      hundred_active: access.active,
      hundred_stage: access.stage,
      hundred_daily_base_used_count: access.baseUsedCount,
      hundred_rewarded_rights: access.rewardedRightsRemaining,
    };

    if (fresh) {
      if (before.hundred_active === true) {
        const error = new Error("Zaten aktif bir 100 kişilik oyununuz var.");
        error.statusCode = 409;
        error.publicCode = "HUNDRED_RUN_ACTIVE";
        throw error;
      }

     /* if (access.baseRightsRemaining > 0) {
        await client.query(
          `UPDATE player_progress SET
             hundred_daily_base_used_count = LEAST(hundred_daily_base_used_count + 1, $2),
             updated_at = NOW()
           WHERE player_id = $1`,
          [req.auth.sub, HUNDRED_DAILY_BASE_RIGHTS]
        );
        await client.query(
          `UPDATE player_game_progress SET hundred_active = TRUE, hundred_stage = 1, updated_at = NOW()
           WHERE player_id = $1 AND game_key = $2`,
          [req.auth.sub, gameKey]
        );
      } else if (Number(before.hundred_rewarded_rights || 0) > 0) {
        await client.query(
          `UPDATE player_progress SET hundred_rewarded_rights = hundred_rewarded_rights - 1, updated_at = NOW()
           WHERE player_id = $1`,
          [req.auth.sub]
        );
        await client.query(
          `UPDATE player_game_progress SET hundred_active = TRUE, hundred_stage = 1, updated_at = NOW()
           WHERE player_id = $1 AND game_key = $2`,
          [req.auth.sub, gameKey]
        );
      } else {
        const error = new Error("Bugünkü 2 ücretsiz 100 kişilik oyun hakkınız bitti. Reklam izleyerek 2 ek oyun hakkı kazanabilirsiniz.");
        error.statusCode = 409;
        error.publicCode = "HUNDRED_DAILY_RIGHT_EXHAUSTED";
        throw error;
      }  */
	   await client.query(
    `UPDATE player_game_progress
     SET hundred_active = TRUE,
         hundred_stage = 1,
         updated_at = NOW()
     WHERE player_id = $1 AND game_key = $2`,
    [req.auth.sub, gameKey]
  );
    }

    // access satırı transaction başında FOR UPDATE ile okundu. Fresh başlangıçta az önce
    // stage=1 yazdık; devam oyununda da access.stage zaten kilitli satırdan geldi.
    const activeAfterStart = fresh ? true : access.active;
    if (!activeAfterStart) {
      const error = new Error("100 kişilik oyun aktif değil.");
      error.statusCode = 409;
      throw error;
    }
    const stage = fresh
      ? 1
      : Math.max(1, Math.min(Number(access.stage || 1), 12));
    const difficulty = hundredDifficultyForStage(stage);
    const puzzle = generatePuzzleForGame(gameKey, difficulty);
    // Eski aktif 100 kişilik challenge'ı kapatma + yenisini eklemeyi tek DB round-trip'te yap.
    await client.query(
      `WITH superseded AS (
         UPDATE secure_game_challenges
         SET completed_at = NOW(), result = '{"status":"superseded"}'::jsonb
         WHERE player_id = $2 AND game_key = $3 AND mode = 'hundred' AND completed_at IS NULL
         RETURNING challenge_id
       )
       INSERT INTO secure_game_challenges
         (challenge_id, player_id, game_key, mode, difficulty, stage, puzzle, expires_at)
       VALUES ($1, $2, $3, 'hundred', $4, $5, $6::jsonb,
               NOW() + ($7 * INTERVAL '1 millisecond'))`,
      [challengeId, req.auth.sub, gameKey, difficulty, stage, JSON.stringify(puzzle), lifetimeMs]
    );
    await client.query("COMMIT");
    res.json({
      ok: true,
      challengeId,
      mode: "hundred",
      gameKey,
      stage,
      puzzle,
      expiresAtMillis: Date.now() + lifetimeMs,
    });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "100 kişilik oyun başlatılamadı.", "hundred start error:");
  } finally {
    client.release();
  }
});

app.post("/game/played", requireAuth, challengeMutationRateLimit, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await markGamePlayedInTransaction(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    res.json({ ok: true, gameKey, hasPlayed: true });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Oyun kaydı güncellenemedi.", "game played marker error:");
  } finally {
    client.release();
  }
});

app.post("/game/hundred/forfeit", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await markGamePlayedInTransaction(client, req.auth.sub, gameKey);
    const response = await forfeitHundredRunInTransaction(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    res.json({ ok: true, ...response, elapsedServerMs: 0, runScore: response.runScore || 0 });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "100 kişilik oyun sonucu işlenemedi.", "hundred forfeit error:");
  } finally {
    client.release();
  }
});

app.post("/game/tournament/state", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  try {
    const state = await readAuthoritativePlayerStateReadMostly(req.auth.sub, gameKey);
    res.json({ ok: true, ...state });
  } catch (error) {
    sendLeaderboardError(res, error, "Turnuva durumu alınamadı.", "tournament state error:");
  }
});

app.post("/game/hundred/rewarded-ad", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const state = await grantHundredRewardedRightInTransaction(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    res.json({ ok: true, ...state });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Ek 100 kişilik oyun hakkı verilemedi.", "hundred rewarded ad error:");
  } finally {
    client.release();
  }
});

app.post("/game/tournament/rewarded-ticket", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const state = await grantTournamentTicketInTransaction(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    res.json({ ok: true, ...state });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Turnuva bileti verilemedi.", "tournament rewarded ticket error:");
  } finally {
    client.release();
  }
});

app.post("/game/tournament/enter", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const state = await enterTournamentInTransaction(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    res.json({ ok: true, ...state, awardedScore: 0 });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Turnuvaya giriş yapılamadı.", "tournament enter error:");
  } finally {
    client.release();
  }
});

// Eski istemcilerin /reset çağrısı da artık ücretsiz yeni turnuva başlatamaz.
// Aynı 5 biletlik authoritative giriş kuralını uygular.
app.post("/game/tournament/reset", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const state = await enterTournamentInTransaction(client, req.auth.sub, gameKey);
    await client.query("COMMIT");
    res.json({ ok: true, ...state, awardedScore: 0 });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Turnuva sıfırlanamadı.", "tournament reset error:");
  } finally {
    client.release();
  }
});

app.post("/game/bot/start", requireAuth, challengeMutationRateLimit, requireGameplaySession, async (req, res) => {
  if (!requireDatabase(res)) return;
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const tournamentMode = req.body.mode === "tournament";
  const matchMode = safeText(req.body.matchMode, "quick", 32);
  const immediateBotMode = !tournamentMode && ["quick", "ready_room", "open_table"].includes(matchMode);
  const challengeId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
  const lifetimeMs = gameDefinition(gameKey).roundDurationMs + (tournamentMode ? TOURNAMENT_PREPARE_MS : 0);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await ensurePlayerGameProgress(client, req.auth.sub, gameKey);
    const requestedDifficulty = secureDifficulty(req.body.difficulty);
    if (!immediateBotMode) {
      await consumeBotFallbackEligibilityInTransaction(
        client,
        req.auth.sub,
        gameModeKey(gameKey, tournamentMode ? "tournament" : "normal"),
        requestedDifficulty
      );
    }

    let stakePoints = 0;
    let finishProfile = null;
    let tournamentResponse = null;
    if (!tournamentMode) {
      const consumed = await consumeGameRightInTransaction(
        client,
        req.auth.sub,
        requestedDifficulty,
        req.body.wagerPoints,
        matchMode === "quick",
        gameKey
      );
      if (matchMode === "open_table") {
        assertOpenTableStake(req.body.wagerPoints, consumed.generalScore, requestedDifficulty);
      }
      stakePoints = consumed.stakePoints;
      finishProfile = consumed.finishProfile;
      tournamentResponse = consumed.tournamentResponse;
    }

    let stage = 1;
    let difficulty = requestedDifficulty;
    const challengeMode = tournamentMode ? "tournament_bot" : "two_player_bot";

    const activeResult = await client.query(
      `SELECT * FROM secure_game_challenges
       WHERE player_id = $1 AND game_key = $2 AND mode = $3 AND completed_at IS NULL
       ORDER BY created_at ASC FOR UPDATE`,
      [req.auth.sub, gameKey, challengeMode]
    );
    for (const activeChallenge of activeResult.rows) {
      const elapsedServerMs = Math.max(0, Date.now() - new Date(activeChallenge.created_at).getTime());
      const normalOutcome = botOutcomeForElapsed(activeChallenge.result?.plan || {}, elapsedServerMs, false);
      const expiredAt = new Date(activeChallenge.expires_at).getTime();
      const isExpiredUnfinishedTwoPlayerBot =
        activeChallenge.mode === "two_player_bot" &&
        Number.isFinite(expiredAt) &&
        Date.now() >= expiredAt &&
        !normalOutcome.resolvable;
      if (isExpiredUnfinishedTwoPlayerBot) {
        await settleTwoPlayerBotChallengeAsDrawInTransaction(client, activeChallenge, req.auth.sub, gameKey);
      } else {
        await settleBotChallengeAsForfeitInTransaction(client, activeChallenge, req.auth.sub, gameKey);
      }
    }

    if (tournamentMode) {
      const progressResult = await client.query(
        `SELECT gp.tournament_stage, gp.tournament_rights, gp.tournament_bank,
                gp.tournament_completed, gp.tournament_entry_active,
                p.tournament_tickets
         FROM player_game_progress gp
         JOIN player_progress p ON p.player_id = gp.player_id
         WHERE gp.player_id = $1 AND gp.game_key = $2
         FOR UPDATE OF gp, p`,
        [req.auth.sub, gameKey]
      );
      const progress = progressResult.rows[0] || {};
      if (
        progress.tournament_entry_active !== true ||
        progress.tournament_completed === true ||
        Number(progress.tournament_rights || 0) <= 0
      ) {
        const error = new Error("Turnuva şu anda başlatılamıyor. Yeni seri için 5 biletle giriş yapılmalıdır.");
        error.statusCode = 409;
        throw error;
      }
      stage = Math.max(1, Math.min(Number(progress.tournament_stage || 1), 8));
      difficulty = "Standard";
      tournamentResponse = {
        currentStage: stage,
        remainingRights: Math.max(0, Math.min(Number(progress.tournament_rights ?? 3), 3)),
        totalScore: Math.max(0, Number(progress.tournament_bank || 0)),
        completed: progress.tournament_completed === true,
        tickets: Math.max(0, Number(progress.tournament_tickets || 0)),
        ticketCost: TOURNAMENT_ENTRY_TICKET_COST,
        entryActive: progress.tournament_entry_active === true,
      };
    }

    const puzzle = tournamentMode
      ? generatePuzzleForGame(gameKey, difficulty)
      : generateTwoPlayerPuzzleForGame(gameKey, difficulty);
    if(gameKey === "number_route" && tournamentMode) {
      const r=await client.query("SELECT general_score, bot_timing_game_count FROM player_game_progress WHERE player_id=$1 AND game_key=$2",[req.auth.sub,gameKey]);
      finishProfile={generalScore:r.rows[0]?.general_score,botGameCount:r.rows[0]?.bot_timing_game_count};
    }
    const basePlan = gameKey === "number_route" ? routeBotPlan(finishProfile || {}, tournamentMode?"tournament":"two_player") : tournamentMode
      ? createTournamentBotPlan(gameKey, stage)
      : createGameAwareBotPlan(gameKey, difficulty, finishProfile || {}, "two_player");
    const plan = tournamentMode
      ? { ...basePlan, startDelayMs: TOURNAMENT_PREPARE_MS }
      : basePlan;
    await client.query(
      `INSERT INTO secure_game_challenges
       (challenge_id, player_id, game_key, mode, difficulty, stage, puzzle, wager_points, expires_at, result)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8,
               NOW() + ($9 * INTERVAL '1 millisecond'), $10::jsonb)`,
      [challengeId, req.auth.sub, gameKey, challengeMode, difficulty, stage,
       JSON.stringify(puzzle), stakePoints, lifetimeMs, JSON.stringify({ status: "active", plan, matchMode, gameKey })]
    );
    if (gameKey === "number_route" || isFirstFinishRaceGameKey(gameKey) || (!tournamentMode && (gameKey === "animal_value" || gameKey === "operation_match" || gameKey === "sets" || (fourGame(gameKey) && gameKey !== "fixed_chain")))) {
      await incrementAdaptiveBotTimingGameInTransaction(client, req.auth.sub, gameKey);
    }
    await client.query("COMMIT");
    res.json({
      ok: true,
      gameKey,
      challengeId,
      mode: challengeMode,
      stage,
      puzzle,
      finishMs: plan.finishMs,
      leaveMs: plan.leaveMs,
      stakePoints,
      matchMode,
      tournament: tournamentResponse,
      expiresAtMillis: Date.now() + lifetimeMs,
    });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Bot eşleşmesi başlatılamadı.", "bot start error:");
  } finally {
    client.release();
  }
});

app.post("/game/challenges/start", requireAuth, challengeMutationRateLimit, requireGameplaySession, async (req, res) => {
  if (!requireDatabase(res)) return;
  const mode = safeText(req.body.mode, "", 32);
  if (mode !== "infinite") {
    res.status(400).json({ ok: false, message: "Bu endpoint yalnızca sonsuz modu destekler." });
    return;
  }
  const gameKey = normalizeBaseGameKey(req.body.gameKey);
  const requestedDifficulty = secureDifficulty(req.body.difficulty);
  const freshInfiniteRun = req.body.fresh === true;
  const forceStage = req.body.forceStage === true;
  const requestedStageRaw = Number(req.body.stage);
  const requestedStage = Number.isSafeInteger(requestedStageRaw)
    ? Math.max(1, Math.min(2_000_000_000, requestedStageRaw))
    : 1;
  const stageJumpBlocked = gameKey === "merge_5120" || gameKey === "digit_hunt" || gameKey === "digit_attack" || gameKey === "number_route" || gameKey === "target_range" || gameKey === "factor_blocks";
  if (forceStage && stageJumpBlocked) {
    res.status(400).json({ ok: false, message: "Bu oyunda aşamaya git testi kullanılamaz." });
    return;
  }
  const challengeId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString("hex");
  const lifetimeMs = isUntimedSingleRunGameKey(gameKey)
    ? 10 * 365 * 24 * 60 * 60 * 1000
    : 7 * 24 * 60 * 60 * 1000;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await ensurePlayerGameProgress(client, req.auth.sub, gameKey);

    if (!forceStage && (freshInfiniteRun || gameKey === "merge_5120")) {
      // Normal yeni sonsuz koşuda ilerleme 1. aşamaya döner. Aşamaya Git ise yalnız test
      // challenge'ı üretir; oyuncunun gerçek sonsuz ilerlemesini/rekoresini değiştirmez.
      await client.query(
        `UPDATE player_game_progress
         SET infinite_run_score = 0, infinite_next_stage = 1, updated_at = NOW()
         WHERE player_id = $1 AND game_key = $2`,
        [req.auth.sub, gameKey]
      );
    }
    const progressResult = await client.query(
      `SELECT infinite_next_stage
       FROM player_game_progress
       WHERE player_id = $1 AND game_key = $2
       FOR UPDATE`,
      [req.auth.sub, gameKey]
    );
    const storedStage = Math.max(1, Math.min(Number(progressResult.rows[0]?.infinite_next_stage || 1), (gameKey === "animal_value" || gameKey === "operation_match" || gameKey === "sets" || fourGame(gameKey)) ? 2_000_000_000 : 1000));
    const stage = forceStage
      ? requestedStage
      : (isUntimedSingleRunGameKey(gameKey) ? 1 : storedStage);
    if (!forceStage && isUntimedSingleRunGameKey(gameKey) && storedStage !== 1) {
      await client.query(
        `UPDATE player_game_progress SET infinite_next_stage = 1, updated_at = NOW()
         WHERE player_id = $1 AND game_key = $2`,
        [req.auth.sub, gameKey]
      );
    }
    const difficultyResolver = gameDefinition(gameKey).infiniteDifficultyForStage;
    const difficulty = typeof difficultyResolver === "function"
      ? secureDifficulty(difficultyResolver(stage, requestedDifficulty))
      : requestedDifficulty;
    const puzzle = generateInfinitePuzzleForGame(gameKey, difficulty, stage);
    if (gameKey === "merge_5120") {
      // 729 sonsuz modu tek ve süresiz bir koşudur; hedef skor/aşama yoktur.
      // Bitiş, oyuncunun dolu sütunun üstüne yeni taş bırakmaya çalışmasıdır.
      puzzle.target = 0;
      puzzle.endOnOverflow = true;
    }
    if (gameKey === "digit_hunt") {
      // RAKAM AVI da tek ve süresiz koşudur. 9×9 alan her yok oluştan sonra yeniden dolduğu
      // için klasik "üst satıra taş dayanması" geometrik olarak oluşamaz; tek-koşu bitişi,
      // tahtada skor üretebilen hiçbir komşu takas kalmamasıdır.
      puzzle.target = 0;
      puzzle.endOnNoLegalMove = true;
    }

    await client.query(
      `WITH superseded AS (
         UPDATE secure_game_challenges
         SET completed_at = NOW(), result = '{"status":"superseded"}'::jsonb
         WHERE player_id = $2 AND game_key = $3 AND mode = $4 AND completed_at IS NULL
           AND (NOT $10::boolean OR COALESCE((result->>'testStageJump')::boolean, FALSE) = TRUE)
         RETURNING challenge_id
       )
       INSERT INTO secure_game_challenges
         (challenge_id, player_id, game_key, mode, difficulty, stage, puzzle, expires_at, result)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, NOW() + ($8 * INTERVAL '1 millisecond'), $9::jsonb)`,
      [
        challengeId, req.auth.sub, gameKey, mode, difficulty, stage,
        JSON.stringify(puzzle), lifetimeMs,
        JSON.stringify(forceStage ? { status: "active", testStageJump: true } : { status: "active" }),
        forceStage
      ]
    );
    await client.query("COMMIT");
    res.json({
      ok: true,
      gameKey,
      challengeId,
      mode,
      stage,
      puzzle,
      expiresAtMillis: Date.now() + lifetimeMs,
    });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Güvenli oyun başlatılamadı.", "challenge start error:");
  } finally {
    client.release();
  }
});

app.post("/game/challenges/progress", requireAuth, challengeMutationRateLimit, requireGameplaySession, async (req, res) => {
  if (!requireDatabase(res)) return;
  const challengeId = safeText(req.body.challengeId, "", 128);
  if (!challengeId) {
    res.status(400).json({ ok: false, message: "challengeId zorunlu." });
    return;
  }

  const moves = Array.isArray(req.body.moves) ? req.body.moves : [];
  const baseMoveCount = Number(req.body.baseMoveCount ?? 0);
  if (!Number.isSafeInteger(baseMoveCount) || baseMoveCount < 0) {
    res.status(400).json({ ok: false, message: "Geçersiz checkpoint sayacı." });
    return;
  }
  // Bu yalnız tek bir HTTP paketinin boyutunu sınırlar. Oyun boyunca yapılabilecek TOPLAM hamle sayısında
  // hiçbir sınır yoktur; eski paketler checkpoint'e işlendiğinde hamle geçmişi saklanmaz.
  if (moves.length > 512) {
    res.status(413).json({ ok: false, message: "Checkpoint paketi çok büyük." });
    return;
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT * FROM secure_game_challenges
       WHERE challenge_id = $1 AND player_id = $2
         AND mode IN ('infinite', 'two_player_bot', 'tournament_bot', 'hundred')
         AND completed_at IS NULL
       FOR UPDATE`,
      [challengeId, req.auth.sub]
    );
    if (result.rowCount === 0) {
      const error = new Error("Aktif oyun doğrulama kaydı bulunamadı.");
      error.statusCode = 404;
      throw error;
    }

    const challenge = result.rows[0];
    const gameKey = normalizeBaseGameKey(challenge.game_key || challenge.puzzle?.gameKey);
    if (gameKey !== "merge_5120" && gameKey !== "digit_hunt" && gameKey !== "number_route") {
      const error = new Error("Bu checkpoint endpoint'i yalnız 729 ve Rakam Avı modlarını destekler.");
      error.statusCode = 400;
      throw error;
    }
    if (Date.now() > new Date(challenge.expires_at).getTime()) {
      const error = new Error("Oyun doğrulama kaydının süresi doldu.");
      error.statusCode = 409;
      throw error;
    }

    if(gameKey==="number_route") {
      if(challenge.mode!=="infinite" || !routeEncoding(challenge.puzzle) || challenge.puzzle.target!==0 || moves.some(x=>!Number.isInteger(x)||x<0||x>1)) {const e=new Error("Geçersiz rota checkpoint'i.");e.statusCode=422;throw e;}
      let count=Number(challenge.progress_state?.moveCount||0), correct=Number(challenge.progress_state?.correct||0), mistakes=Number(challenge.progress_state?.mistakes||0);
      if(baseMoveCount>count){const e=new Error("Rota checkpoint sayacı ileride.");e.statusCode=422;throw e;}
      for(let i=Math.max(0,count-baseMoveCount);i<moves.length;i++){
        if(mistakes>=3)break;
        if(moves[i]===routeWave(challenge.puzzle.numbers[0],count,true).correct)correct++;else mistakes++;
        count++;
      }
      const prior=await client.query("SELECT infinite_score FROM player_game_progress WHERE player_id=$1 AND game_key=$2 FOR UPDATE",[req.auth.sub,gameKey]);
      const old=Number(prior.rows[0]?.infinite_score||0);
      if(correct>old){await grantInfiniteMilestoneDiamondsInTransaction(client,req.auth.sub,gameKey,old,correct);await applyGameInfiniteHighScoreInTransaction(client,req.auth.sub,gameKey,correct);}
      const checkpoint={moveCount:count,correct,mistakes};
      await client.query("UPDATE secure_game_challenges SET progress_state=$2::jsonb WHERE challenge_id=$1",[challengeId,JSON.stringify(checkpoint)]);
      await client.query("UPDATE player_game_progress SET infinite_run_score=$3,infinite_next_stage=1,updated_at=NOW() WHERE player_id=$1 AND game_key=$2",[req.auth.sub,gameKey,correct]);
      await client.query("COMMIT");res.json({ok:true,...checkpoint,infiniteScore:Math.max(old,correct)});return;
    }
    if (gameKey === "digit_hunt") {
      const state = digitHuntApplyCheckpointMoves(
        challenge.puzzle,
        challenge.progress_state,
        baseMoveCount,
        moves
      );
      if (!state) {
        const error = new Error("Rakam Avı checkpoint hamleleri doğrulanamadı.");
        error.statusCode = 422;
        throw error;
      }
      const checkpointPayload = digitHuntInfiniteCheckpointPayload(state);
      await client.query(
        `UPDATE secure_game_challenges
         SET progress_state = $2::jsonb
         WHERE challenge_id = $1`,
        [challengeId, JSON.stringify(checkpointPayload)]
      );
      await client.query("COMMIT");
      res.json({ ok: true, ...checkpointPayload });
      return;
    }

    const state = merge5120ApplyCheckpointMoves(
      challenge.puzzle,
      challenge.progress_state,
      baseMoveCount,
      moves
    );
    if (!state) {
      const error = new Error("729 checkpoint hamleleri doğrulanamadı.");
      error.statusCode = 422;
      throw error;
    }

    const checkpointPayload = merge5120InfiniteCheckpointPayload(state);
    // Sonsuz 729'da klasik skor alanı hiç saklanmaz; score yalnız rekabetçi/100 kişilik
    // checkpoint'in kaldığı yeri doğrulamak için gereklidir.
    if (challenge.mode === "infinite") delete checkpointPayload.score;
    let xpDelta = 0;
    let diamondDelta = 0;
    let stateAfter = null;

    // 729 sonsuz ekonomisindeki yüksek-taş/XP ödülü yalnız sonsuz modda çalışır.
    // Rekabetçi ve 100 kişilik modlarda bu endpoint yalnız kompakt doğrulama checkpoint'ini ilerletir.
    if (challenge.mode === "infinite") {
      await ensurePlayerGameProgress(client, req.auth.sub, gameKey);
      const progressBefore = await client.query(
        `SELECT infinite_score FROM player_game_progress
         WHERE player_id = $1 AND game_key = $2 FOR UPDATE`,
        [req.auth.sub, gameKey]
      );
      const oldHighExponent = Math.max(0, Number(progressBefore.rows[0]?.infinite_score || 0));
      const newHighExponent = Math.max(oldHighExponent, Number(state.maxTileEver || 0));
      const newlyPassedPowers = Math.max(0, newHighExponent - oldHighExponent);
      xpDelta = Math.min(2_000_000_000, newlyPassedPowers * 20);
      if (newHighExponent > oldHighExponent) {
        diamondDelta = await grantInfiniteMilestoneDiamondsInTransaction(
          client, req.auth.sub, gameKey, oldHighExponent, newHighExponent
        );
        await applyGameInfiniteHighScoreInTransaction(client, req.auth.sub, gameKey, newHighExponent);
      }
      if (xpDelta > 0) {
        await client.query(
          `UPDATE player_progress
           SET total_xp = LEAST(total_xp + $2, 2000000000), updated_at = NOW()
           WHERE player_id = $1`,
          [req.auth.sub, xpDelta]
        );
      }
      stateAfter = await readAuthoritativePlayerState(client, req.auth.sub, gameKey);
    }

    await client.query(
      `UPDATE secure_game_challenges
       SET progress_state = $2::jsonb
       WHERE challenge_id = $1`,
      [challengeId, JSON.stringify(checkpointPayload)]
    );
    await client.query("COMMIT");
    res.json({
      ok: true,
      ...checkpointPayload,
      xpDelta,
      diamondDelta,
      diamondBalance: stateAfter?.diamondBalance ?? null,
      infiniteScore: stateAfter ? (stateAfter.gameInfiniteScore ?? stateAfter.infiniteScore) : 0,
      totalXp: stateAfter?.totalXp ?? null,
    });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Oyun ilerlemesi kaydedilemedi.", "checkpoint error:");
  } finally {
    client.release();
  }
});

app.post("/game/challenges/complete", requireAuth, challengeMutationRateLimit, requireGameplaySession, async (req, res) => {
  if (!requireDatabase(res)) return;
  const challengeId = safeText(req.body.challengeId, "", 128);
  if (!challengeId) {
    res.status(400).json({ ok: false, message: "challengeId zorunlu." });
    return;
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT * FROM secure_game_challenges
       WHERE challenge_id = $1 AND player_id = $2
         AND mode IN ('infinite', 'two_player_bot', 'tournament_bot', 'hundred')
       FOR UPDATE`,
      [challengeId, req.auth.sub]
    );
    if (result.rowCount === 0) {
      const error = new Error("Oyun doğrulama kaydı bulunamadı."); error.statusCode = 404; throw error;
    }
    const challenge = result.rows[0];
    const gameKey = normalizeBaseGameKey(challenge.game_key || challenge.puzzle?.gameKey);
    if (challenge.completed_at) {
      const previousResponse = await rebuildStoredChallengeResponseInTransaction(client, req.auth.sub, challenge.result);
      if (previousResponse) {
        await client.query("COMMIT");
        res.json(previousResponse);
        return;
      }
      const error = new Error("Bu oyun sonucu daha önce işlendi."); error.statusCode = 409; throw error;
    }
    if (Date.now() > new Date(challenge.expires_at).getTime() + (gameKey==="number_route"?60_000:0)) {
      const error = new Error("Oyun süresi doldu."); error.statusCode = 409; throw error;
    }
    const elapsedServerMs = Date.now() - new Date(challenge.created_at).getTime();
    if (elapsedServerMs < 500) {
      const error = new Error("Sonuç olağan dışı hızda gönderildi."); error.statusCode = 409; throw error;
    }
    if (challenge.mode === "hundred" && elapsedServerMs > gameDefinition(gameKey).hundredStageDurationMs) {
      const error = new Error("100 kişilik oyun aşamasının süresi doldu.");
      error.statusCode = 409;
      error.publicCode = "HUNDRED_STAGE_EXPIRED";
      throw error;
    }
    const mergeInfiniteSingleRun = challenge.mode === "infinite" && gameKey === "merge_5120";
    const digitHuntInfiniteSingleRun = challenge.mode === "infinite" && gameKey === "digit_hunt";
    const digitAttackInfiniteSingleRun = challenge.mode === "infinite" && ["digit_attack","number_route","target_range","factor_blocks"].includes(gameKey);
    const infiniteStageJumpTest = challenge.mode === "infinite" && challenge.result?.testStageJump === true;
    let replayedMergeState = null;
    let replayedDigitHuntState = null;
    let digitAttackEvaluation = null;

    if (gameKey === "merge_5120") {
      const mergeAnswer = req.body?.answer || {};
      const hasCheckpointAnswer = Array.isArray(mergeAnswer.board) &&
        Number.isSafeInteger(Number(mergeAnswer.baseMoveCount)) &&
        Number.isSafeInteger(Number(mergeAnswer.totalMoveCount));
      if (hasCheckpointAnswer) {
        replayedMergeState = merge5120ApplyCheckpointMoves(
          challenge.puzzle,
          challenge.progress_state,
          mergeAnswer.baseMoveCount,
          mergeAnswer.moves
        );
        if (!replayedMergeState || !merge5120AnswerMatchesState(replayedMergeState, mergeAnswer)) {
          const error = new Error("729 checkpoint state'i sunucuda doğrulanamadı.");
          error.statusCode = 422;
          throw error;
        }
      } else if (!validateChallengeAnswer(challenge.puzzle, req.body.numberSlots, req.body.operators, mergeAnswer)) {
        const error = new Error("729 oyun sonucu sunucuda doğrulanamadı."); error.statusCode = 422; throw error;
      }
      if (mergeInfiniteSingleRun && replayedMergeState &&
          !merge5120OverflowColumnIsValid(replayedMergeState, mergeAnswer.overflowColumn)) {
        const error = new Error("729 sonsuz oyunu yalnız üst sınır aşıldığında tamamlanabilir.");
        error.statusCode = 422;
        throw error;
      }
    } else if (gameKey === "digit_hunt") {
      const digitAnswer = req.body?.answer || {};
      const hasCheckpointAnswer = Array.isArray(digitAnswer.board) &&
        Number.isSafeInteger(Number(digitAnswer.baseMoveCount)) &&
        Number.isSafeInteger(Number(digitAnswer.totalMoveCount)) &&
        Number.isSafeInteger(Number(digitAnswer.spawnCounter));

      if (hasCheckpointAnswer) {
        replayedDigitHuntState = digitHuntApplyCheckpointMoves(
          challenge.puzzle,
          challenge.progress_state,
          digitAnswer.baseMoveCount,
          digitAnswer.moves
        );
        if (!replayedDigitHuntState || !digitHuntAnswerMatchesCheckpointState(replayedDigitHuntState, digitAnswer)) {
          const error = new Error("Rakam Avı checkpoint state'i sunucuda doğrulanamadı.");
          error.statusCode = 422;
          throw error;
        }
      } else {
        // Eski istemciler tüm hamle geçmişini gönderebilir; geçiş döneminde desteklenir.
        replayedDigitHuntState = replayDigitHunt(challenge.puzzle, digitAnswer);
        if (!replayedDigitHuntState || safeScoreNumber(digitAnswer.score, 0) !== safeScoreNumber(replayedDigitHuntState.score, 0)) {
          const error = new Error("Rakam Avı oyun sonucu sunucuda doğrulanamadı.");
          error.statusCode = 422;
          throw error;
        }
      }
      if (digitHuntInfiniteSingleRun && digitHuntHasLegalMove(
        replayedDigitHuntState.board,
        Number(challenge.puzzle.numbers?.[0] || 1),
        replayedDigitHuntState.spawnCounter,
        challenge.puzzle.initialGrid,
        true
      )) {
        const error = new Error("RAKAM AVI sonsuz oyunu yalnız geçerli hamle kalmadığında tamamlanabilir.");
        error.statusCode = 422;
        throw error;
      }
    } else if (["digit_attack","number_route"].includes(gameKey)) {
      digitAttackEvaluation = digitAttackEvaluateAnswer(challenge.puzzle, req.body?.answer || {});
      if (!digitAttackEvaluation || !digitAttackEvaluation.terminal ||
          !validateDigitAttackChallengeAnswer(challenge.puzzle, req.body?.answer || {})) {
        const error = new Error("Rakam Saldırısı sonucu sunucuda doğrulanamadı."); error.statusCode = 422; throw error;
      }
    } else if (!validateChallengeAnswer(challenge.puzzle, req.body.numberSlots, req.body.operators, req.body.answer)) {
      const error = new Error("Oyun sonucu sunucuda doğrulanamadı."); error.statusCode = 422; throw error;
    }
    if(gameKey==="prime_balloons"&&!primeHitsAvailable(challenge.puzzle,req.body?.answer?.grid,botGameplayElapsedMs(challenge.result?.plan||{},elapsedServerMs))){
      const error=new Error("Henüz oluşmamış balon seçimi.");error.statusCode=422;throw error;
    }
    if(gameKey==="factor_blocks") digitAttackEvaluation=f15BlockReplay(challenge.puzzle,req.body?.answer?.grid);
    if(gameKey==="target_range") {
      digitAttackEvaluation=rangeStatus(challenge.puzzle,req.body?.answer?.grid);
      if(!digitAttackEvaluation || botGameplayElapsedMs(challenge.result?.plan||{},elapsedServerMs)+1800<rangeMinimumMs(challenge.puzzle,req.body.answer.grid)) {
        const error=new Error("İşlemler henüz tamamlanmadı.");error.statusCode=422;throw error;
      }
    }
    let answerWon;
    if (replayedMergeState) {
      answerWon = (challenge.mode === "two_player_bot" || challenge.mode === "tournament_bot")
        ? merge5120StateReached729(replayedMergeState)
        : mergeInfiniteSingleRun ? true : merge5120StateIsWinning(challenge.puzzle, replayedMergeState);
    } else if (replayedDigitHuntState) {
      answerWon = (challenge.mode === "two_player_bot" || challenge.mode === "tournament_bot")
        ? digitHuntStateFinishedFiniteRun(challenge.puzzle, replayedDigitHuntState)
        : true;
    } else {
      answerWon = challengeAnswerIsWinning(
        challenge.puzzle, req.body.numberSlots, req.body.operators, req.body.answer
      );
      if ((challenge.mode === "two_player_bot" || challenge.mode === "tournament_bot") && gameKey === "merge_5120") {
        answerWon = merge5120AnswerReached729(challenge.puzzle, req.body.answer || {});
      }
      if ((challenge.mode === "two_player_bot" || challenge.mode === "tournament_bot") && gameKey === "digit_hunt") {
        answerWon = digitHuntAnswerFinishedFiniteRun(challenge.puzzle, req.body.answer || {});
      }
    }
    if (digitHuntInfiniteSingleRun) answerWon = true;
    const wrongAnswerReason = gameKey === "factor_blocks" ? "top_overflow" : gameKey === "shortest_path"
      ? "wrong_route"
      : ["digit_attack","number_route","prime_balloons","mine_field","target_range"].includes(gameKey) ? "three_mistakes" : "wrong_answer";

    let won = null;
    let outcomeReason = null;
    let rewards = challengeRewards(challenge.mode, challenge.stage, gameKey);
    if (mergeInfiniteSingleRun) {
      // 729'da klasik skor hesabı yoktur. Sonsuz değer en yüksek 3^n taşının üssü,
      // XP ise yalnız daha önce görülmemiş yeni üsler için 20'şer puandır.
      rewards = { generalDelta: 0, infiniteDelta: 0, xpDelta: 0 };
      won = true;
      outcomeReason = "top_overflow";
    }
    if (digitHuntInfiniteSingleRun) {
      const gameScore = safeScoreNumber(replayedDigitHuntState?.score, req.body?.answer?.score);
      // Rakam Avı sonsuz puanı doğrudan kişisel en yüksek oyun skorudur.
      // XP aşağıda eski kişisel rekorla karşılaştırılarak yalnız yeni 1000'lik eşikler için verilir.
      rewards = { generalDelta: 0, infiniteDelta: gameScore, xpDelta: 0 };
      won = true;
      outcomeReason = "no_legal_move";
    }
    if (challenge.mode === "two_player_bot" || challenge.mode === "tournament_bot") {
      let outcome = answerWon
        ? botOutcomeForElapsed(challenge.result?.plan || {}, elapsedServerMs, true)
        : { resolvable: true, won: false, reason: wrongAnswerReason };
      if(gameKey==="number_route") {
        const gameplay=botGameplayElapsedMs(challenge.result?.plan || {},elapsedServerMs);
        const claimed=Number(req.body?.answer?.routeTerminalElapsedMs);
        const minimum=Math.floor(Number(digitAttackEvaluation?.reachedWave||0)*10000/12)-250;
        if(!Number.isSafeInteger(claimed)||claimed<minimum||claimed>Math.min(gameplay+1000,305000)){const e=new Error("Geçersiz rota bitiş zamanı.");e.statusCode=422;throw e;}
        const plan=challenge.result?.plan||{};
        const event=botPlanTimeMs(plan.leaveMs)??botPlanTimeMs(plan.finishMs);
        if(event!==null&&event<claimed)outcome=botOutcomeForElapsed(plan,elapsedServerMs,true);
        else outcome=answerWon?{resolvable:true,won:true,reason:"player_solved_first"}:{resolvable:true,won:false,reason:wrongAnswerReason};
      }
      won = outcome.won;
      outcomeReason = outcome.reason;
      rewards = twoPlayerBotRewards(challenge.difficulty, won === true, challenge.wager_points);
    }

    if (challenge.mode === "hundred") {
      await markGamePlayedInTransaction(client, req.auth.sub, gameKey);
      const hundredResult = answerWon
        ? await completeHundredStageInTransaction(client, req.auth.sub, Number(challenge.stage), gameKey)
        : await forfeitHundredRunInTransaction(client, req.auth.sub, gameKey);
      if (answerWon) {
        await recordTaskEventInTransaction(client, {
          playerId: req.auth.sub,
          sourceKey: `challenge:${challengeId}`,
          eventType: "game",
          gameKey,
          multiplayer: true,
          won: true,
        });
      }
      const response = {
        ok: true, gameKey, ...hundredResult,
        runScore: hundredResult.runScore || 0,
        won: answerWon ? hundredResult.won : false,
        outcomeReason: answerWon ? null : wrongAnswerReason,
        elapsedServerMs,
      };
      await client.query(
        `UPDATE secure_game_challenges SET completed_at = NOW(), result = $2::jsonb WHERE challenge_id = $1`,
        [challengeId, JSON.stringify(compactChallengeResult(response))]
      );
      await client.query("COMMIT");
      res.json(response);
      return;
    }

    if (challenge.mode === "tournament_bot") {
      await markGamePlayedInTransaction(client, req.auth.sub, gameKey);
      const tournamentResult = await applyTournamentOutcomeInTransaction(
        client, req.auth.sub, won, Number(challenge.stage), gameKey
      );
      await recordTaskEventInTransaction(client, {
        playerId: req.auth.sub,
        sourceKey: `challenge:${challengeId}`,
        eventType: "game",
        gameKey,
        multiplayer: true,
        won: won === true,
      });
      const response = {
        ok: true, gameKey, ...tournamentResult,
        runScore: tournamentResult.runScore || 0,
        won, outcomeReason,
        elapsedServerMs: botGameplayElapsedMs(challenge.result?.plan || {}, elapsedServerMs),
      };
      await client.query(
        `UPDATE secure_game_challenges SET completed_at = NOW(), result = $2::jsonb WHERE challenge_id = $1`,
        [challengeId, JSON.stringify(compactChallengeResult(response))]
      );
      await client.query("COMMIT");
      res.json(response);
      return;
    }

    // Aşamaya Git yalnız geliştirme/test akışıdır. Test challenge'ları gerçek oynanmış oyun,
    // görev ilerlemesi, sonsuz rekoru, XP veya kalıcı next-stage state'i üretmez.
    if (!infiniteStageJumpTest) {
      await markGamePlayedInTransaction(client, req.auth.sub, gameKey);
    }
    let infiniteRunScore = 0;
    let state;

    if (infiniteStageJumpTest) {
      const completedStage = Math.max(1, Math.min(Number(challenge.stage || 1), 2_000_000_000));
      state = await readAuthoritativePlayerState(client, req.auth.sub, gameKey);
      const response = {
        ok: true, gameKey, ...state,
        generalDelta: 0, infiniteDelta: 0, xpDelta: 0,
        runScore: completedStage,
        won: answerWon === true,
        outcomeReason: answerWon === true ? null : wrongAnswerReason,
        elapsedServerMs,
        testStageJump: true,
      };
      await client.query(
        `UPDATE secure_game_challenges SET completed_at = NOW(), result = $2::jsonb WHERE challenge_id = $1`,
        [challengeId, JSON.stringify(compactChallengeResult(response))]
      );
      await client.query("COMMIT");
      res.json(response);
      return;
    }

    if (challenge.mode === "infinite" && !answerWon) {
      await ensurePlayerGameProgress(client, req.auth.sub, gameKey);

      if (digitAttackInfiniteSingleRun) {
        // Rakam Saldırısı Sonsuz puanı = oyuncunun bugüne kadar ulaştığı en yüksek dalga.
        // Üçüncü yanlışın geldiği terminal dalga da ulaşılan dalga olarak sayılır.
        const reachedWave = digitAttackReachedWave(challenge, digitAttackEvaluation);
        const progressBefore = await client.query(
          `SELECT infinite_score FROM player_game_progress
           WHERE player_id = $1 AND game_key = $2 FOR UPDATE`,
          [req.auth.sub, gameKey]
        );
        const oldHighWave = Math.max(0, Number(progressBefore.rows[0]?.infinite_score || 0));
        if (reachedWave > oldHighWave) {
          await grantInfiniteMilestoneDiamondsInTransaction(
            client, req.auth.sub, gameKey, oldHighWave, reachedWave
          );
          await applyGameInfiniteHighScoreInTransaction(client, req.auth.sub, gameKey, reachedWave);
        }
        await client.query(
          `UPDATE player_game_progress
           SET infinite_run_score = $3, infinite_next_stage = 1, updated_at = NOW()
           WHERE player_id = $1 AND game_key = $2`,
          [req.auth.sub, gameKey, reachedWave]
        );
      } else {
        await client.query(
          `UPDATE player_game_progress
           SET infinite_run_score = 0, infinite_next_stage = 1, updated_at = NOW()
           WHERE player_id = $1 AND game_key = $2`,
          [req.auth.sub, gameKey]
        );
      }
      state = await readAuthoritativePlayerState(client, req.auth.sub, gameKey);
      await recordTaskEventInTransaction(client, {
        playerId: req.auth.sub,
        sourceKey: `challenge:${challengeId}`,
        eventType: "game",
        gameKey,
        multiplayer: false,
        won: false,
      });
      const response = {
        ok: true, gameKey, ...state,
        generalDelta: 0, infiniteDelta: 0, xpDelta: 0,
        runScore: digitAttackInfiniteSingleRun
          ? digitAttackReachedWave(challenge, digitAttackEvaluation)
          : 0,
        won: false, outcomeReason: wrongAnswerReason, elapsedServerMs,
      };
      await client.query(
        `UPDATE secure_game_challenges SET completed_at = NOW(), result = $2::jsonb WHERE challenge_id = $1`,
        [challengeId, JSON.stringify(compactChallengeResult(response))]
      );
      await client.query("COMMIT");
      res.json(response);
      return;
    }
    if (challenge.mode === "infinite") {
      await ensurePlayerGameProgress(client, req.auth.sub, gameKey);
      const progressBefore = await client.query(
        `SELECT infinite_score, infinite_run_score FROM player_game_progress
         WHERE player_id = $1 AND game_key = $2 FOR UPDATE`,
        [req.auth.sub, gameKey]
      );
      const oldHighScore = Math.max(0, Number(progressBefore.rows[0]?.infinite_score || 0));
      let awardedXp = 0;
      let awardedDiamonds = 0;

      if (mergeInfiniteSingleRun) {
        // Son checkpoint'ten sonra kalan birkaç hamle yeni bir en-yüksek taş üretmiş olabilir.
        // Bitişte de aynı rekor kontrolünü yaparak hiçbir 3^n kilometre taşını kaçırma.
        const finalHighExponent = Math.max(0, Number(replayedMergeState?.maxTileEver || 0));
        const newHighExponent = Math.max(oldHighScore, finalHighExponent);
        const newlyPassedPowers = Math.max(0, newHighExponent - oldHighScore);
        awardedXp = Math.min(2_000_000_000, newlyPassedPowers * 20);
        if (newHighExponent > oldHighScore) {
          awardedDiamonds = await grantInfiniteMilestoneDiamondsInTransaction(
            client, req.auth.sub, gameKey, oldHighScore, newHighExponent
          );
          await applyGameInfiniteHighScoreInTransaction(
            client, req.auth.sub, gameKey, newHighExponent
          );
        }
        await client.query(
          `UPDATE player_game_progress
           SET infinite_run_score = 0, infinite_next_stage = 1, updated_at = NOW()
           WHERE player_id = $1 AND game_key = $2`,
          [req.auth.sub, gameKey]
        );
        infiniteRunScore = 0;
      } else if (digitHuntInfiniteSingleRun) {
        const gameScore = Math.max(0, Number(rewards.infiniteDelta || 0));
        const newHighScore = Math.max(oldHighScore, gameScore);
        // Her yeni 1000'lik kişisel-rekor eşiği yalnız bir kez 20 XP verir.
        // Eski rekor aşılmazsa veya yeni bir 1000 eşiği geçilmezse XP yoktur.
        const oldMilestone = Math.floor(oldHighScore / 1000);
        const newMilestone = Math.floor(newHighScore / 1000);
        awardedXp = gameScore > oldHighScore
          ? Math.max(0, newMilestone - oldMilestone) * 20
          : 0;
        if (newHighScore > oldHighScore) {
          awardedDiamonds = await grantInfiniteMilestoneDiamondsInTransaction(
            client, req.auth.sub, gameKey, oldHighScore, newHighScore
          );
          await applyGameInfiniteHighScoreInTransaction(
            client, req.auth.sub, gameKey, newHighScore
          );
        }
        await client.query(
          `UPDATE player_game_progress
           SET infinite_run_score = $3,
               infinite_next_stage = 1,
               updated_at = NOW()
           WHERE player_id = $1 AND game_key = $2`,
          [req.auth.sub, gameKey, gameScore]
        );
        infiniteRunScore = gameScore;
      } else if (digitAttackInfiniteSingleRun) {
        // Rakam Saldırısı aşamasız tek koşudur. Sonsuz puan, bu koşuda ulaşılan dalga
        // ile kişisel en yüksek dalganın maksimumudur; next-stage her zaman 1 kalır.
        const reachedWave = digitAttackReachedWave(challenge, digitAttackEvaluation);
        if (reachedWave > oldHighScore) {
          awardedDiamonds = await grantInfiniteMilestoneDiamondsInTransaction(
            client, req.auth.sub, gameKey, oldHighScore, reachedWave
          );
          await applyGameInfiniteHighScoreInTransaction(client, req.auth.sub, gameKey, reachedWave);
        }
        await client.query(
          `UPDATE player_game_progress
           SET infinite_run_score = $3,
               infinite_next_stage = 1,
               updated_at = NOW()
           WHERE player_id = $1 AND game_key = $2`,
          [req.auth.sub, gameKey, reachedWave]
        );
        infiniteRunScore = reachedWave;
        awardedXp = 0;
      } else {
        const completedStage = Math.max(1, Math.min(Number(challenge.stage || 1), (gameKey === "animal_value" || gameKey === "operation_match" || gameKey === "sets" || fourGame(gameKey)) ? 2_000_000_000 : 1000));
        const newHighStage = Math.max(oldHighScore, completedStage);
        // Normal sonsuz oyunlarda sonsuz puan = gelinen en yüksek aşama.
        // Aynı/alt aşamalar tekrar oynanırsa XP verilmez; yeni rekor aşamasında sabit 20 XP verilir.
        awardedXp = completedStage > oldHighScore ? 20 : 0;
        if (newHighStage > oldHighScore) {
          awardedDiamonds = await grantInfiniteMilestoneDiamondsInTransaction(
            client, req.auth.sub, gameKey, oldHighScore, newHighStage
          );
          await applyGameInfiniteHighScoreInTransaction(
            client, req.auth.sub, gameKey, newHighStage
          );
        }
        await client.query(
          `UPDATE player_game_progress
           SET infinite_run_score = $3,
               infinite_next_stage = GREATEST(infinite_next_stage, $4 + 1),
               updated_at = NOW()
           WHERE player_id = $1 AND game_key = $2`,
          [req.auth.sub, gameKey, completedStage, completedStage]
        );
        infiniteRunScore = completedStage;
      }

      rewards = {
        ...rewards,
        infiniteDelta: (mergeInfiniteSingleRun || digitAttackInfiniteSingleRun) ? 0 : infiniteRunScore,
        xpDelta: awardedXp,
        diamondDelta: awardedDiamonds,
      };
      if (awardedXp > 0) {
        await client.query(
          `UPDATE player_progress
           SET total_xp = LEAST(total_xp + $2, 2000000000), updated_at = NOW()
           WHERE player_id = $1`,
          [req.auth.sub, awardedXp]
        );
      }
      if (Number(rewards.generalDelta || 0) !== 0) {
        await applyGameGeneralScoreDeltaInTransaction(
          client, req.auth.sub, gameKey, Number(rewards.generalDelta || 0)
        );
      }
      state = await readAuthoritativePlayerState(client, req.auth.sub, gameKey);
      await recordTaskEventInTransaction(client, {
        playerId: req.auth.sub,
        sourceKey: `challenge:${challengeId}`,
        eventType: "game",
        gameKey,
        multiplayer: false,
        won: true,
      });
    } else {
      const firstFinishBotRace =
        (challenge.mode === "two_player_bot" || challenge.mode === "tournament_bot") &&
        isFirstFinishRaceGameKey(gameKey);
      state = await applyTwoPlayerBotRewardsInTransaction(
        client,
        req.auth.sub,
        rewards,
        {
          finishElapsedMs: firstFinishBotRace
            ? (answerWon ? elapsedServerMs : null)
            : (isScoreBasedGameKey(gameKey) ? null : (answerWon ? elapsedServerMs : null)),
          gameKey
        }
      );
      await recordTaskEventInTransaction(client, {
        playerId: req.auth.sub,
        sourceKey: `challenge:${challengeId}`,
        eventType: "game",
        gameKey,
        multiplayer: true,
        won: won === true,
      });
    }
    const response = {
      ok: true,
      gameKey,
      ...state,
      generalDelta: Number(rewards.generalDelta || 0),
      infiniteDelta: Number(rewards.infiniteDelta || 0),
      xpDelta: Number(rewards.xpDelta || 0),
      diamondDelta: Number(rewards.diamondDelta || 0),
      runScore: mergeInfiniteSingleRun ? 0 : Number(
        digitAttackInfiniteSingleRun ? infiniteRunScore : (state.runScore || infiniteRunScore || 0)
      ),
      won,
      outcomeReason,
      elapsedServerMs,
      gameScore: mergeInfiniteSingleRun
        ? null
        : (((challenge.mode === "two_player_bot" || challenge.mode === "tournament_bot") && isFirstFinishRaceGameKey(gameKey))
            ? null
            : (isScoreBasedGameKey(gameKey) ? Math.max(0, Number(req.body?.answer?.score || 0)) : null)),
      opponentGameScore: ((challenge.mode === "two_player_bot" || challenge.mode === "tournament_bot") && isFirstFinishRaceGameKey(gameKey))
        ? null
        : (isScoreBasedGameKey(gameKey) ? Math.max(0, Number(challenge.result?.plan?.score || 0)) : null),
    };
    await client.query(
      `UPDATE secure_game_challenges SET completed_at = NOW(), result = $2::jsonb WHERE challenge_id = $1`,
      [challengeId, JSON.stringify(compactChallengeResult(response))]
    );
    await client.query("COMMIT");
    res.json(response);
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Oyun sonucu doğrulanamadı.", "challenge complete error:");
  } finally {
    client.release();
  }
});

app.post("/game/bot/resolve", requireAuth, requireGameplaySession, async (req, res) => {
  if (!requireDatabase(res)) return;
  const challengeId = safeText(req.body.challengeId, "", 128);
  if (!challengeId) {
    res.status(400).json({ ok: false, message: "challengeId zorunlu." });
    return;
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT * FROM secure_game_challenges
       WHERE challenge_id = $1 AND player_id = $2
         AND mode IN ('two_player_bot', 'tournament_bot')
       FOR UPDATE`,
      [challengeId, req.auth.sub]
    );
    if (result.rowCount === 0) {
      const error = new Error("Bot eşleşmesi bulunamadı."); error.statusCode = 404; throw error;
    }
    const challenge = result.rows[0];
    const gameKey = normalizeBaseGameKey(challenge.game_key || challenge.puzzle?.gameKey);
    if (challenge.completed_at) {
      const previousResponse = await rebuildStoredChallengeResponseInTransaction(
        client,
        req.auth.sub,
        challenge.result
      );
      if (previousResponse) {
        await client.query("COMMIT");
        res.json(previousResponse);
        return;
      }
      const error = new Error("Bu bot eşleşmesi daha önce sonuçlandı."); error.statusCode = 409; throw error;
    }
    const elapsedServerMs = Math.max(0, Date.now() - new Date(challenge.created_at).getTime());
    const timeoutAsDraw = req.body.timeoutAsDraw === true;
    let outcome = botOutcomeForElapsed(challenge.result?.plan || {}, elapsedServerMs, false);

    if (!outcome.resolvable && timeoutAsDraw && challenge.mode === "two_player_bot") {
      const expiresAt = new Date(challenge.expires_at).getTime();
      if (Number.isFinite(expiresAt) && Date.now() >= expiresAt) {
        outcome = { resolvable: true, won: null, reason: "time_draw" };
      }
    }

    if (!outcome.resolvable) {
      const error = new Error("Bot eşleşmesi henüz sonuçlanmadı."); error.statusCode = 409; throw error;
    }

    await markGamePlayedInTransaction(client, req.auth.sub, gameKey);
    let response;
    if (challenge.mode === "tournament_bot") {
      const tournamentResult = await applyTournamentOutcomeInTransaction(
        client, req.auth.sub, outcome.won, Number(challenge.stage), gameKey
      );
      response = {
        ok: true,
        ...tournamentResult,
        runScore: tournamentResult.runScore || 0,
        won: outcome.won,
        outcomeReason: outcome.reason,
        elapsedServerMs: botGameplayElapsedMs(challenge.result?.plan || {}, elapsedServerMs),
      };
    } else if (outcome.won === null) {
      response = await settleTwoPlayerBotChallengeAsDrawInTransaction(
        client,
        challenge,
        req.auth.sub,
        gameKey,
        elapsedServerMs
      );
    } else {
      const rewards = twoPlayerBotRewards(challenge.difficulty, outcome.won === true, challenge.wager_points);
      const state = await applyTwoPlayerBotRewardsInTransaction(client, req.auth.sub, rewards, { gameKey });
      response = {
        ok: true,
        ...state,
        generalDelta: rewards.generalDelta,
        infiniteDelta: 0,
        xpDelta: rewards.xpDelta,
        won: outcome.won,
        outcomeReason: outcome.reason,
        elapsedServerMs,
      };
    }

    if (outcome.won !== null) {
      await recordTaskEventInTransaction(client, {
        playerId: req.auth.sub,
        sourceKey: `challenge:${challengeId}`,
        eventType: "game",
        gameKey,
        multiplayer: true,
        won: outcome.won === true,
      });

      await client.query(
        `UPDATE secure_game_challenges
         SET completed_at = NOW(), result = $2::jsonb
         WHERE challenge_id = $1`,
        [challengeId, JSON.stringify(compactChallengeResult(response))]
      );
    }
    await client.query("COMMIT");
    res.json(response);
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Bot eşleşmesi sonuçlandırılamadı.", "bot resolve error:");
  } finally {
    client.release();
  }
});

app.post("/game/bot/forfeit", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const challengeId = safeText(req.body.challengeId, "", 128);
  if (!challengeId) {
    res.status(400).json({ ok: false, message: "challengeId zorunlu." });
    return;
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      `SELECT * FROM secure_game_challenges
       WHERE challenge_id = $1 AND player_id = $2
         AND mode IN ('two_player_bot', 'tournament_bot')
       FOR UPDATE`,
      [challengeId, req.auth.sub]
    );
    if (result.rowCount === 0) {
      const error = new Error("Bot eşleşmesi bulunamadı."); error.statusCode = 404; throw error;
    }
    const challenge = result.rows[0];
    const gameKey = normalizeBaseGameKey(challenge.game_key || challenge.puzzle?.gameKey);
    if (challenge.completed_at) {
      const previousResponse = await rebuildStoredChallengeResponseInTransaction(
        client,
        req.auth.sub,
        challenge.result
      );
      if (previousResponse) {
        await client.query("COMMIT");
        res.json(previousResponse);
        return;
      }
      const error = new Error("Bu bot eşleşmesi daha önce sonuçlandı.");
      error.statusCode = 409;
      throw error;
    }
    const elapsedServerMs = Math.max(0, Date.now() - new Date(challenge.created_at).getTime());

    // Kullanıcı reconnect ekranındayken botun doğal sonucu zaten oluşmuş olabilir.
    // Özellikle leaveMs geçmişse veya bot 3 yanlış/terminal hata ile kaybetmişse,
    // sonradan "Hayır" denmesi bu mevcut kullanıcı galibiyetini mağlubiyete çeviremez.
    const naturalOutcome = botOutcomeForElapsed(
      challenge.result?.plan || {},
      elapsedServerMs,
      false
    );
    const botAlreadyLost = naturalOutcome.resolvable === true && naturalOutcome.won === true;
    const effectiveWon = botAlreadyLost ? true : false;
    const effectiveReason = botAlreadyLost ? naturalOutcome.reason : "player_forfeit";

    await markGamePlayedInTransaction(client, req.auth.sub, gameKey);
    let response;
    if (challenge.mode === "tournament_bot") {
      const tournamentResult = await applyTournamentOutcomeInTransaction(
        client, req.auth.sub, effectiveWon, Number(challenge.stage), gameKey
      );
      response = {
        ok: true,
        ...tournamentResult,
        runScore: tournamentResult.runScore || 0,
        won: effectiveWon,
        outcomeReason: effectiveReason,
        elapsedServerMs: botGameplayElapsedMs(challenge.result?.plan || {}, elapsedServerMs),
      };
    } else {
      const rewards = twoPlayerBotRewards(challenge.difficulty, effectiveWon, challenge.wager_points);
      const state = await applyTwoPlayerBotRewardsInTransaction(client, req.auth.sub, rewards, { gameKey });
      response = {
        ok: true,
        ...state,
        generalDelta: rewards.generalDelta,
        infiniteDelta: 0,
        xpDelta: rewards.xpDelta,
        won: effectiveWon,
        outcomeReason: effectiveReason,
        elapsedServerMs,
      };
    }
    await recordTaskEventInTransaction(client, {
      playerId: req.auth.sub,
      sourceKey: `challenge:${challengeId}`,
      eventType: "game",
      gameKey,
      multiplayer: true,
      won: effectiveWon,
    });
    await client.query(
      `UPDATE secure_game_challenges SET completed_at = NOW(), result = $2::jsonb WHERE challenge_id = $1`,
      [challengeId, JSON.stringify(compactChallengeResult(response))]
    );
    await client.query("COMMIT");
    res.json(response);
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Bot eşleşmesi terk sonucu işlenemedi.", "bot forfeit error:");
  } finally {
    client.release();
  }
});



app.get("/tasks/state", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  try {
    // Claim tablosu kaldırıldığı için görev merkezi common path'te tek task-state SELECT +
    // tek read-mostly player-state SELECT ile, transaction açmadan yüklenebilir.
    const taskCenter = await readTaskCenterStateReadMostly(req.auth.sub);
    const state = await readAuthoritativePlayerStateReadMostly(req.auth.sub);
    res.json({ ok: true, taskCenter, ...state });
  } catch (error) {
    sendLeaderboardError(res, error, "Görevler yüklenemedi.", "task state error:");
  }
});

app.post("/tasks/login", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const client = await pool.connect();
  let taskCenter;
  try {
    await client.query("BEGIN");
    const daily = taskPeriodInfo("daily");
    const aggregate = await recordTaskEventInTransaction(client, {
      playerId: req.auth.sub,
      sourceKey: `login:${daily.key}`,
      eventType: "login",
    });
    taskCenter = await buildTaskCenterStateFromAggregate(
      client,
      req.auth.sub,
      aggregate || taskAggregateSkeleton()
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Günlük giriş görevi kaydedilemedi.", "task login error:");
    return;
  } finally {
    client.release();
  }

  try {
    const state = await readAuthoritativePlayerStateReadMostly(req.auth.sub);
    res.json({ ok: true, taskCenter, ...state });
  } catch (error) {
    sendLeaderboardError(res, error, "Günlük giriş görevi kaydedildi ancak oyuncu durumu yüklenemedi.", "task login state error:");
  }
});

app.post("/tasks/reward-game", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  let rewardGameKey;
  try {
    rewardGameKey = normalizeBaseGameKey(req.body?.gameKey);
  } catch (error) {
    res.status(400).json({ ok: false, code: "INVALID_GAME", message: "Geçersiz görev puanı oyunu." });
    return;
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const taskCenter = await updateTaskRewardGameInTransaction(
      client, req.auth.sub, rewardGameKey
    );
    await client.query("COMMIT");
    res.json({ ok: true, taskCenter });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Görev puanı oyunu değiştirilemedi.", "task reward game error:");
  } finally {
    client.release();
  }
});

app.post("/tasks/claim", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  const periodType = safeText(req.body.periodType, "daily", 16).toLowerCase();
  const taskCode = safeText(req.body.taskCode, "", 64).toLowerCase();
  if (!TASK_PERIOD_CONFIG[periodType] || !taskCode) {
    res.status(400).json({ ok: false, message: "Geçersiz görev ödülü isteği." });
    return;
  }
  const allowedCodes = new Set([...TASK_DEFINITIONS.map((item) => item.code), "all_complete"]);
  if (!allowedCodes.has(taskCode)) {
    res.status(400).json({ ok: false, message: "Bilinmeyen görev kodu." });
    return;
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const taskCenter = await claimTaskRewardInTransaction(
      client,
      req.auth.sub,
      periodType,
      taskCode
    );
    const state = await readAuthoritativePlayerState(
      client, req.auth.sub, safeTaskRewardGameKey(taskCenter.rewardGameKey)
    );
    await client.query("COMMIT");
    res.json({ ok: true, taskCenter, ...state });
  } catch (error) {
    await client.query("ROLLBACK");
    sendLeaderboardError(res, error, "Görev ödülü alınamadı.", "task claim error:");
  } finally {
    client.release();
  }
});

app.post(
  "/leaderboard/username/claim",
  requireAuth,
  async (req, res) => {
    if (!requireDatabase(res)) return;

    const playerId = req.auth.sub;
    const rawUsername = String(req.body.username ?? "");
    const validationError = validateRequestedUsername(rawUsername);
    if (validationError) {
      res.status(400).json({ ok: false, code: "INVALID_USERNAME", message: validationError });
      return;
    }
    const username = rawUsername;
    const country = safeCountry(req.body.country);

    const client = await pool.connect();

    try {
      await client.query("BEGIN");
      await ensureAuthenticatedPlayer(client, playerId);
      const currentResult = await client.query(
        `SELECT username, username_user_set, username_change_count, username_last_changed_at
         FROM players WHERE player_id = $1 FOR UPDATE`,
        [playerId]
      );
      const current = currentResult.rows[0] || {};
      const isInitial = current.username_user_set !== true;
      const changeCount = Math.max(0, Number(current.username_change_count || 0));
      if (!isInitial && String(current.username || "") === username) {
        await client.query("COMMIT");
        res.json({
          ok: true,
          username,
          changeCountAfterInitial: changeCount,
          lastChangeTimeMillis: current.username_last_changed_at
            ? new Date(current.username_last_changed_at).getTime()
            : 0,
        });
        return;
      }
      if (!isInitial && changeCount > 0 && current.username_last_changed_at) {
        const nextChangeAt = new Date(current.username_last_changed_at).getTime() + USERNAME_CHANGE_COOLDOWN_MS;
        if (Date.now() < nextChangeAt) {
          const error = new Error("Kullanıcı adını tekrar değiştirmek için 1 ay beklemelisin.");
          error.statusCode = 429;
          error.publicCode = "USERNAME_CHANGE_COOLDOWN";
          error.nextChangeAtMillis = nextChangeAt;
          throw error;
        }
      }

      await claimOrCreatePlayer(client, playerId, username, country);
      const nextChangeCount = isInitial ? 0 : changeCount + 1;
      await client.query(
        `UPDATE players SET username_user_set = TRUE,
           username_change_count = $2,
           username_last_changed_at = CASE WHEN $3 THEN username_last_changed_at ELSE NOW() END,
           updated_at = NOW()
         WHERE player_id = $1`,
        [playerId, nextChangeCount, isInitial]
      );

      await client.query("COMMIT");

      res.json({
        ok: true,
        username,
        changeCountAfterInitial: nextChangeCount,
        lastChangeTimeMillis: isInitial ? 0 : Date.now(),
      });
    } catch (error) {
      await client.query("ROLLBACK");

      sendLeaderboardError(
        res,
        error,
        "Kullanıcı adı kaydedilemedi.",
        "username claim error:"
      );
    } finally {
      client.release();
    }
  }
);

app.post(
  "/leaderboard/scores/sync",
  requireAuth,
  async (req, res) => {
    // Güvenlik: istemcinin gönderdiği toplam skor artık kabul edilmez.
    // Skor yalnızca sunucunun doğruladığı challenge sonucu ile değişir.
    res.json({ ok: true, skipped: true, serverAuthoritative: true });
  }
);

app.post(
  "/leaderboard/scores/add",
  requireAuth,
  async (req, res) => {
    // Güvenlik: APK'dan gelen serbest puan farkı kabul edilmez.
    // Uyumlu eski istemciler hata almadan devam eder; fakat puan yazılmaz.
    res.json({ ok: true, skipped: true, serverAuthoritative: true });
  }
);

const LEADERBOARD_SERVER_CACHE_TTL_MS = Math.max(
  10_000,
  Math.min(5 * 60_000, Number(process.env.LEADERBOARD_CACHE_TTL_MS || 60_000) || 60_000)
);
const LEADERBOARD_SERVER_CACHE_MAX_ENTRIES = Math.max(
  16,
  Math.min(2_000, Number(process.env.LEADERBOARD_CACHE_MAX_ENTRIES || 128) || 128)
);
const LEADERBOARD_SERVER_CACHE_CLEANUP_INTERVAL_MS = Math.max(
  10_000,
  Math.min(60_000, LEADERBOARD_SERVER_CACHE_TTL_MS)
);
const leaderboardResponseCache = new Map();
const leaderboardRequestsInFlight = new Map();

function cleanupLeaderboardResponseCache(now = Date.now()) {
  for (const [key, entry] of leaderboardResponseCache) {
    if (now - entry.createdAtMillis >= LEADERBOARD_SERVER_CACHE_TTL_MS) {
      leaderboardResponseCache.delete(key);
    }
  }

  while (leaderboardResponseCache.size > LEADERBOARD_SERVER_CACHE_MAX_ENTRIES) {
    const oldestKey = leaderboardResponseCache.keys().next().value;
    if (oldestKey === undefined) break;
    leaderboardResponseCache.delete(oldestKey);
  }
}

function setLeaderboardResponseCacheEntry(key, rows) {
  cleanupLeaderboardResponseCache();

  // Map ekleme sırasını LRU sırası olarak kullan: güncellenen anahtar en sona taşınır.
  leaderboardResponseCache.delete(key);
  leaderboardResponseCache.set(key, {
    createdAtMillis: Date.now(),
    rows,
  });

  cleanupLeaderboardResponseCache();
}

function leaderboardServerCacheKey({ gameKey, scoreType, period, scope, country, monthKey }) {
  return [
    normalizeBaseGameKey(gameKey),
    scoreType,
    period,
    scope,
    scope === "country" ? country : "*",
    period === "month" ? monthKey : "*",
  ].join("|");
}

async function queryLeaderboardTopRows({ gameKey, scoreType, period, scope, country, monthKey }) {
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const scoreColumn = period === "month"
    ? (scoreType === "infinite" ? "monthly_infinite_score" : "monthly_general_score")
    : (scoreType === "infinite" ? "infinite_score" : "general_score");
  const values = [baseGameKey];
  const conditions = [
    `gp.game_key = $1`,
    `gp.has_played = TRUE`,
    `gp.${scoreColumn} > 0`,
  ];

  if (period === "month") {
    values.push(monthKey);
    conditions.push(`gp.monthly_key = $${values.length}`);
  }

  if (scope === "country") {
    values.push(country);
    conditions.push(`p.country = $${values.length}`);
  }

  const result = await pool.query(
    `SELECT
       gp.player_id,
       p.username,
       p.country,
       gp.${scoreColumn} AS score
     FROM player_game_progress gp
     JOIN players p ON p.player_id = gp.player_id
     WHERE ${conditions.join(" AND ")}
     ORDER BY
       gp.${scoreColumn} DESC,
       gp.player_id ASC
     LIMIT 100`,
    values
  );

  // Yalnız ilk 100 kesin sıra döner. 100 sonrası tüm listeye ROW_NUMBER() uygulanmaz;
  // yalnız isteği yapan oyuncunun kaba sıra bandı ayrı ve indeksli tek sorguyla hesaplanır.
  return result.rows.map((row, index) => ({
    rank: index + 1,
    playerId: String(row.player_id || ""),
    username: row.username,
    country: row.country,
    score: safeScoreNumber(row.score),
  }));
}

function leaderboardRankRangeLabel(rankValue) {
  const rank = Math.max(1, Math.floor(Number(rankValue || 1)));
  if (rank <= 100) return String(rank);
  const bandSize = rank <= 1_000 ? 100 : rank <= 10_000 ? 1_000 : 10_000;
  const start = Math.floor((rank - 1) / bandSize) * bandSize + 1;
  const end = start + bandSize - 1;
  return `${start}-${end}`;
}

async function queryLeaderboardPersonalRank({
  playerId, gameKey, scoreType, period, scope, country, monthKey
}) {
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const scoreColumn = period === "month"
    ? (scoreType === "infinite" ? "monthly_infinite_score" : "monthly_general_score")
    : (scoreType === "infinite" ? "infinite_score" : "general_score");
  const ownValues = [playerId, baseGameKey];
  const ownConditions = [
    `gp.player_id = $1`,
    `gp.game_key = $2`,
    `gp.has_played = TRUE`,
    `gp.${scoreColumn} > 0`,
  ];
  if (period === "month") {
    ownValues.push(monthKey);
    ownConditions.push(`gp.monthly_key = $${ownValues.length}`);
  }
  if (scope === "country") {
    ownValues.push(country);
    ownConditions.push(`p.country = $${ownValues.length}`);
  }
  const own = await pool.query(
    `SELECT gp.${scoreColumn} AS score
     FROM player_game_progress gp
     JOIN players p ON p.player_id = gp.player_id
     WHERE ${ownConditions.join(" AND ")}
     LIMIT 1`,
    ownValues
  );
  if (own.rowCount === 0) return null;
  const myScore = safeScoreNumber(own.rows[0]?.score);

  // Yalnız kullanıcının bandını bulmak için tek indeksli COUNT yapılır; tüm satırlar istemciye
  // gönderilmez ve ROW_NUMBER() ile bütün leaderboard materyalize edilmez. Sonuç zaten kaba banttır.
  const countValues = [baseGameKey, myScore, playerId];
  const countConditions = [
    `gp.game_key = $1`,
    `gp.has_played = TRUE`,
    `gp.${scoreColumn} > 0`,
    `(gp.${scoreColumn} > $2 OR (gp.${scoreColumn} = $2 AND gp.player_id < $3))`,
  ];
  if (period === "month") {
    countValues.push(monthKey);
    countConditions.push(`gp.monthly_key = $${countValues.length}`);
  }
  if (scope === "country") {
    countValues.push(country);
    countConditions.push(`p.country = $${countValues.length}`);
  }
  const rankResult = await pool.query(
    `SELECT COUNT(*)::bigint AS ahead
     FROM player_game_progress gp
     JOIN players p ON p.player_id = gp.player_id
     WHERE ${countConditions.join(" AND ")}`,
    countValues
  );
  const rank = Math.max(1, Number(rankResult.rows[0]?.ahead || 0) + 1);
  return {
    score: myScore,
    rank: rank <= 100 ? rank : null,
    rankRange: leaderboardRankRangeLabel(rank),
  };
}

async function loadLeaderboardRowsCached(args) {
  const key = leaderboardServerCacheKey(args);
  const now = Date.now();
  cleanupLeaderboardResponseCache(now);

  const cached = leaderboardResponseCache.get(key);
  if (cached && now - cached.createdAtMillis < LEADERBOARD_SERVER_CACHE_TTL_MS) {
    // LRU: kullanılan anahtarı Map'in sonuna taşı. TTL ise oluşturulma zamanına göre devam eder.
    leaderboardResponseCache.delete(key);
    leaderboardResponseCache.set(key, cached);
    return cached.rows;
  }

  if (cached) {
    leaderboardResponseCache.delete(key);
  }

  // Aynı cache boşluğunda yüzlerce eşzamanlı istek gelirse yalnızca bir DB sorgusu çalışsın.
  const existingRequest = leaderboardRequestsInFlight.get(key);
  if (existingRequest) return existingRequest;

  const request = queryLeaderboardTopRows(args)
    .then((rows) => {
      setLeaderboardResponseCacheEntry(key, rows);
      return rows;
    })
    .finally(() => {
      if (leaderboardRequestsInFlight.get(key) === request) {
        leaderboardRequestsInFlight.delete(key);
      }
    });

  leaderboardRequestsInFlight.set(key, request);
  return request;
}

app.get("/leaderboard", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;

  const gameKey = normalizeBaseGameKey(req.query.gameKey || "target_number");
  const scoreType = req.query.scoreType === "infinite" ? "infinite" : "general";
  const period = req.query.period === "month" ? "month" : "all";
  const scope = req.query.scope === "country" ? "country" : "world";
  const country = safeCountry(req.query.country);
  const monthKey = currentMonthKey();

  try {
    const rows = await loadLeaderboardRowsCached({
      gameKey,
      scoreType,
      period,
      scope,
      country,
      monthKey,
    });
    const topRow = rows.find((row) => row.playerId === String(req.auth.sub));
    const myRank = topRow
      ? { score: topRow.score, rank: topRow.rank, rankRange: String(topRow.rank) }
      : await queryLeaderboardPersonalRank({
          playerId: String(req.auth.sub), gameKey, scoreType, period, scope, country, monthKey,
        });
    const publicRows = rows.map(({ playerId: _playerId, ...row }) => row);

    res.json({
      ok: true,
      gameKey,
      scoreType,
      period,
      scope,
      country,
      monthKey,
      myRank,
      rows: publicRows,
    });
  } catch (error) {
    console.error("leaderboard get error:", {
      message: error.message,
      code: error.code,
      detail: error.detail,
      stack: error.stack,
    });

    res.status(500).json({
      ok: false,
      message: "Skor tablosu alınamadı.",
    });
  }
});

const io = new Server(server, {
  path: SOCKET_PATH,

  cors: {
    origin: true,
    methods: ["GET", "POST"],
    credentials: false,
  },

  transports: [
    "websocket",
    "polling",
  ],

  allowEIO3: true,
  pingInterval: 25_000,
  pingTimeout: 20_000,

  allowRequest: (req, callback) => {
    if (process.env.LOG_SOCKET_HANDSHAKES === 'true') {
      console.log(
        'Socket.IO handshake request:',
        req.url,
        'origin:',
        req.headers.origin || '-'
      );
    }
    const clientIp = forwardedClientIp(req);
    const limit = consumeSecurityRateLimit(
      "socket-handshake",
      clientIp,
      Math.max(10, Math.min(200, Number(process.env.SOCKET_HANDSHAKE_RATE_LIMIT_PER_MINUTE || 40) || 40)),
      60_000
    );
    if (!limit.allowed) {
      callback("RATE_LIMITED", false);
      return;
    }
    callback(null, true);
  },
});

const waitingQueues = new Map();
const activeRooms = new Map();
const realtimeRooms = new Map();
const privateRooms = new Map();
const publicOpenTables = new Map();
const generatedLobbyBots = new Map();
// Hazır salon botları PostgreSQL'e yazılmaz. Aynı oyun+zorluk+lig için bütün
// oyuncular aynı RAM havuzunu görür; oyun gerçekten başladığında yalnız o bot
// slotu yeni bir botla değiştirilir. Render yeniden başlarsa epoch değiştiği için
// önceki süreçteki bot isimleri de kendiliğinden yeniden üretilmez.
const sharedLobbyBotPools = new Map();
const LOBBY_BOT_PROCESS_EPOCH = crypto.randomBytes(8).toString("hex");
let ephemeralLobbyBotIndex = 1_000_000;

// Oyuncunun toplam oyun puanına hiçbir üst sınır koymaz. Kullanıcının puanı trilyonlarca
// olabilir. Bu sabit yalnız normal İkili oyunda bir masanın/bahsin puan değerini sınırlar.
const TWO_PLAYER_MAX_TABLE_STAKE = 10_000_000;

const TWO_PLAYER_ROOM_GROUPS = [
  { id: "acemi", title: "Acemi Masaları", subtitle: "10 - 100", minScore: 10, maxScore: 100 },
  { id: "bronz", title: "Bronz Salon", subtitle: "80 - 500", minScore: 80, maxScore: 500 },
  { id: "gumus", title: "Gümüş Salon", subtitle: "250 - 2.000", minScore: 250, maxScore: 2_000 },
  { id: "altin", title: "Altın Salon", subtitle: "1.000 - 10.000", minScore: 1_000, maxScore: 10_000 },
  { id: "platin", title: "Platin Salon", subtitle: "4.000 - 50.000", minScore: 4_000, maxScore: 50_000 },
  { id: "elmas", title: "Elmas Salon", subtitle: "20.000 - 200.000", minScore: 20_000, maxScore: 200_000 },
  { id: "efsane", title: "Efsane Salon", subtitle: "200.000 - 2.000.000", minScore: 200_000, maxScore: 2_000_000 },
  { id: "sonsuz", title: "Sonsuz Masa", subtitle: "1.000.000 - 10.000.000", minScore: 1_000_000, maxScore: TWO_PLAYER_MAX_TABLE_STAKE },
];

const LOBBY_ROOM_COUNT_RANGES = [
  { min: 25, max: 50 }, // Acemi
  { min: 20, max: 45 }, // Bronz
  { min: 20, max: 40 }, // Gümüş
  { min: 20, max: 35 }, // Altın
  { min: 15, max: 35 }, // Platin
  { min: 15, max: 30 }, // Elmas
  { min: 15, max: 25 }, // Efsane
  { min: 10, max: 20 }, // Sonsuz
];

const LOBBY_BOT_FIRST_PARTS = [
  "Atlas", "Luna", "Nova", "Mira", "Arda", "Sora", "Raven", "Astra",
  "Deniz", "Leo", "Nora", "Akira", "Mert", "Mila", "Vega", "Jin",
  "Kuzey", "Sofia", "Noah", "Vera", "Ember", "Orion", "Arya", "Kai",
];
const LOBBY_BOT_SECOND_PARTS = [
  "Fox", "Sky", "Prime", "Storm", "Ruzgar", "Nova", "Moon", "Wolf",
  "Star", "Blade", "Wave", "Pixel", "Spark", "Zen", "Knight", "Dream",
];
const LOBBY_BOT_COUNTRIES = [
  "TR", "US", "GB", "ES", "FR", "DE", "IT", "BR", "MX", "ID", "RU", "UA",
  "JP", "CN", "KR", "TH", "EG", "SA", "IR", "IN", "BD", "PK", "VN", "AR",
];

function stableLobbyInt(seed, minimumInclusive, maximumExclusive) {
  const minimum = Math.floor(Number(minimumInclusive || 0));
  const maximum = Math.floor(Number(maximumExclusive || minimum + 1));
  if (maximum <= minimum) return minimum;
  const digest = crypto.createHash("sha256").update(String(seed)).digest();
  return minimum + (digest.readUInt32BE(0) % (maximum - minimum));
}

function sharedLobbyBotIdentity(groupId, botIndex) {
  const safeIndex = Math.max(0, Math.floor(Number(botIndex || 0)));
  const groupIndex = Math.max(0, TWO_PLAYER_ROOM_GROUPS.findIndex((group) => group.id === groupId));
  const seed = `shared-lobby-bot-v2:${LOBBY_BOT_PROCESS_EPOCH}:${groupId}:${safeIndex}`;
  const first = LOBBY_BOT_FIRST_PARTS[stableLobbyInt(`${seed}:first`, 0, LOBBY_BOT_FIRST_PARTS.length)];
  const second = LOBBY_BOT_SECOND_PARTS[stableLobbyInt(`${seed}:second`, 0, LOBBY_BOT_SECOND_PARTS.length)];
  const uniqueNumber = groupIndex * 100_000 + safeIndex + 1;
  const pattern = stableLobbyInt(`${seed}:pattern`, 0, 5);
  const name = pattern === 0
    ? `${first}${second}${uniqueNumber}`
    : pattern === 1
      ? `${first}.${second}${uniqueNumber}`
      : pattern === 2
        ? `${first}${uniqueNumber}`
        : pattern === 3
          ? `${second}${first}${uniqueNumber}`
          : `${first}_${second}${uniqueNumber}`;
  return {
    name: name.slice(0, 40),
    country: LOBBY_BOT_COUNTRIES[stableLobbyInt(`${seed}:country`, 0, LOBBY_BOT_COUNTRIES.length)],
  };
}

function sharedLobbyBotListingId(gameKey, difficulty, groupId, botIndex) {
  return `bot:shared:${normalizeBaseGameKey(gameKey)}:${secureDifficulty(difficulty)}:${groupId}:${Math.max(0, Math.floor(Number(botIndex || 0)))}`;
}

function parseSharedLobbyBotListingId(listingId) {
  const parts = String(listingId || "").split(":");
  if (parts.length !== 6 || parts[0] !== "bot" || parts[1] !== "shared") return null;
  const botIndex = Number(parts[5]);
  if (!Number.isInteger(botIndex) || botIndex < 0) return null;
  return {
    gameKey: normalizeBaseGameKey(parts[2]),
    difficulty: secureDifficulty(parts[3]),
    groupId: safeText(parts[4], "", 32),
    botIndex,
  };
}

function roomGroupForStake(stakePoints) {
  const stake = Math.max(0, Number(stakePoints || 0));
  return TWO_PLAYER_ROOM_GROUPS.find((group) =>
    stake >= group.minScore && (group.maxScore == null || stake <= group.maxScore)
  ) || TWO_PLAYER_ROOM_GROUPS[TWO_PLAYER_ROOM_GROUPS.length - 1];
}

function roomTargetCount(groupIndex, gameKey, difficulty) {
  const range = LOBBY_ROOM_COUNT_RANGES[groupIndex] || { min: 10, max: 20 };
  // Beş dakikalık ortak dilim aynı lig/oyun/zorluktaki bütün oyunculara aynı temel sayıyı verir.
  const timeBucket = Math.floor(Date.now() / (5 * 60_000));
  return stableLobbyInt(
    `lobby-count-v1:${groupIndex}:${normalizeBaseGameKey(gameKey)}:${secureDifficulty(difficulty)}:${timeBucket}`,
    range.min,
    range.max + 1
  );
}

function generatedRoomRoundCount(groupIndex, _currentMultiRoomCount, _targetCount, botIndex = 0) {
  if (groupIndex < 3) return 1;
  // Botun el sayısı listing önbelleği silinse bile yalnız botIndex'ten yeniden üretilebilsin.
  return botIndex % 2 === 0
    ? stableLobbyInt(`lobby-round-v1:${groupIndex}:${botIndex}`, 2, 4)
    : 1;
}

function expireGeneratedLobbyBots() {
  const now = Date.now();
  for (const [listingId, bot] of generatedLobbyBots.entries()) {
    if (now - Number(bot.createdAt || 0) > 3 * 60 * 1000) generatedLobbyBots.delete(listingId);
  }
}

function sharedLobbyBotPoolKey(gameKey, difficulty, groupId) {
  return `${normalizeBaseGameKey(gameKey)}::${secureDifficulty(difficulty)}::${String(groupId || "")}`;
}

function ensureSharedLobbyBotPool(gameKey, difficulty, groupId, desiredCount) {
  const key = sharedLobbyBotPoolKey(gameKey, difficulty, groupId);
  let poolState = sharedLobbyBotPools.get(key);
  if (!poolState) {
    poolState = { activeBotIndexes: [], nextBotIndex: 0 };
    sharedLobbyBotPools.set(key, poolState);
  }
  const needed = Math.max(0, Math.floor(Number(desiredCount || 0)));
  while (poolState.activeBotIndexes.length < needed) {
    poolState.activeBotIndexes.push(poolState.nextBotIndex);
    poolState.nextBotIndex += 1;
  }
  return poolState.activeBotIndexes.slice(0, needed);
}

function isSharedLobbyBotActive(gameKey, difficulty, groupId, botIndex) {
  const state = sharedLobbyBotPools.get(sharedLobbyBotPoolKey(gameKey, difficulty, groupId));
  return Boolean(state?.activeBotIndexes?.includes(Math.max(0, Math.floor(Number(botIndex || 0)))));
}

function replaceSharedLobbyBotSlot(gameKey, difficulty, groupId, botIndex) {
  const key = sharedLobbyBotPoolKey(gameKey, difficulty, groupId);
  const state = sharedLobbyBotPools.get(key);
  if (!state) return false;
  const oldIndex = Math.max(0, Math.floor(Number(botIndex || 0)));
  const slotIndex = state.activeBotIndexes.indexOf(oldIndex);
  if (slotIndex < 0) return false;

  const replacementIndex = state.nextBotIndex;
  state.nextBotIndex += 1;
  state.activeBotIndexes[slotIndex] = replacementIndex;
  generatedLobbyBots.delete(sharedLobbyBotListingId(gameKey, difficulty, groupId, oldIndex));
  emitRoomLobbyChanged(difficulty, gameKey);
  return true;
}

function nextEphemeralLobbyBot(groupId) {
  const botIndex = ephemeralLobbyBotIndex;
  ephemeralLobbyBotIndex += 1;
  return { botIndex, identity: sharedLobbyBotIdentity(groupId, botIndex) };
}

function consumeReadyRoomLobbyBotAfterPlayStarted(room) {
  const reservation = room?.lobbyBotReservation;
  if (!reservation || room.lobbyBotReservationConsumed === true) return;
  room.lobbyBotReservationConsumed = true;
  replaceSharedLobbyBotSlot(
    reservation.gameKey,
    reservation.difficulty,
    reservation.groupId,
    reservation.botIndex
  );
}

function deterministicLobbyStakeForGroup(group, difficulty, botIndex) {
  const minimum = Math.max(group.minScore, minimumTwoPlayerStake(difficulty));
  const maximum = Math.max(minimum, Number(group.maxScore ?? TWO_PLAYER_MAX_TABLE_STAKE));
  if (maximum <= minimum) return minimum;

  const span = maximum - minimum;
  const preferredMaximum = Math.min(maximum, minimum + Math.max(1, Math.ceil(span / 6)));
  const useLowerBand = stableLobbyInt(`lobby-stake-band-v1:${group.id}:${difficulty}:${botIndex}`, 0, 100) < 75;
  const lower = useLowerBand ? minimum : Math.min(maximum, preferredMaximum + 1);
  const upper = useLowerBand ? preferredMaximum : maximum;
  let stake = stableLobbyInt(`lobby-stake-v1:${group.id}:${difficulty}:${botIndex}`, lower, upper + 1);
  if (stableLobbyInt(`lobby-stake-friendly-v1:${group.id}:${difficulty}:${botIndex}`, 0, 100) < 40) {
    const rounded = Math.round(stake / 50) * 50;
    if (rounded >= lower && rounded <= upper) stake = rounded;
  }
  return Math.max(minimum, Math.min(maximum, stake));
}

function randomStakeForGroup(group, difficulty) {
  const minimum = Math.max(group.minScore, minimumTwoPlayerStake(difficulty));
  const maximum = group.maxScore == null
    ? Math.min(2_000_000_000, Math.max(minimum, minimum * secureRandomInt(2, 15)))
    : Math.max(minimum, group.maxScore);

  if (maximum <= minimum) return minimum;

  // Hazır odalardaki botların büyük çoğunluğunu salonun alt puan sınırına yakın tut.
  // Kapalı aralıklı salonlarda alt band, toplam puan aralığının ilk 1/6'sıdır.
  // Örn. Efsane Salon: 200.000 - 2.000.000 => alt bant 200.000 - 500.000.
  // Botların %75'i bu alt banttan, %25'i ise kalan üst aralıktan seçilir.
  const preferredMaximum = group.maxScore == null
    ? Math.min(maximum, minimum + Math.max(1, Math.floor(minimum * 1.5)))
    : Math.min(maximum, minimum + Math.max(1, Math.ceil((maximum - minimum) / 6)));

  const shouldUseLowerBand = preferredMaximum >= maximum || secureRandomInt(0, 100) < 75;
  if (shouldUseLowerBand) {
    return randomStakeWithNaturalEnding(minimum, preferredMaximum);
  }

  return randomStakeWithNaturalEnding(preferredMaximum + 1, maximum);
}


function buildSharedLobbyBotTable(gameKey, difficulty, groupId, botIndex, listingIdOverride = null) {
  const groupIndex = TWO_PLAYER_ROOM_GROUPS.findIndex((item) => item.id === groupId);
  if (groupIndex < 0) return null;
  const group = TWO_PLAYER_ROOM_GROUPS[groupIndex];
  const identity = sharedLobbyBotIdentity(group.id, botIndex);
  const targetCount = roomTargetCount(groupIndex, gameKey, difficulty);
  const roundCount = generatedRoomRoundCount(groupIndex, 0, targetCount, botIndex);
  return {
    listingId: listingIdOverride || sharedLobbyBotListingId(gameKey, difficulty, group.id, botIndex),
    botIndex,
    groupId: group.id,
    player: {
      id: `bot_shared_${group.id}_${botIndex}`,
      name: identity.name,
      country: identity.country,
      isBot: true,
    },
    gameKey: normalizeBaseGameKey(gameKey),
    difficulty: secureDifficulty(difficulty),
    stakePoints: deterministicLobbyStakeForGroup(group, difficulty, botIndex),
    roundCount,
    createdAt: Date.now(),
    stateless: true,
  };
}

const LOBBY_EVENT_DEBOUNCE_MS = Math.max(100, Math.min(2_000,
  Number(process.env.LOBBY_EVENT_DEBOUNCE_MS || 500) || 500));
// Eski uygulama sürümleri scoped lobby aboneliğini bilmez. Geçiş döneminde yalnız bu eski
// socket'lere legacy event gönderilir; yeni istemciler global yayından tamamen çıkarılır.
const ENABLE_LEGACY_LOBBY_BROADCAST = process.env.ENABLE_LEGACY_LOBBY_BROADCAST === 'true';
const lobbyChangeTimers = new Map();

function lobbySocketRoom(difficulty, gameKey = "target_number") {
  return `lobby:${normalizeBaseGameKey(gameKey)}:${secureDifficulty(difficulty)}`;
}

function emitRoomLobbyChanged(difficulty, gameKey = "target_number") {
  const normalizedDifficulty = secureDifficulty(difficulty);
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const timerKey = `${baseGameKey}:${normalizedDifficulty}`;
  const previous = lobbyChangeTimers.get(timerKey);
  if (previous) clearTimeout(previous);
  const timer = setTimeout(() => {
    lobbyChangeTimers.delete(timerKey);
    const payload = { gameKey: baseGameKey, difficulty: normalizedDifficulty, changedAtMillis: Date.now() };
    io.to(lobbySocketRoom(normalizedDifficulty, baseGameKey)).emit("room_lobby_changed", payload);
    if (ENABLE_LEGACY_LOBBY_BROADCAST) {
      for (const connectedSocket of io.sockets.sockets.values()) {
        if (connectedSocket.data?.supportsScopedLobbyEvents === true) continue;
        connectedSocket.emit("room_lobby_changed", payload);
      }
    }
  }, LOBBY_EVENT_DEBOUNCE_MS);
  timer.unref?.();
  lobbyChangeTimers.set(timerKey, timer);
}

function removeOpenTablesForSocket(socketId) {
  const changed = new Set();
  for (const [listingId, table] of publicOpenTables.entries()) {
    if (table.ownerSocketId === socketId) {
      changed.add(`${normalizeBaseGameKey(table.gameKey)}::${table.difficulty}`);
      publicOpenTables.delete(listingId);
    }
  }
  for (const item of changed) {
    const [gameKey, difficulty] = item.split("::");
    emitRoomLobbyChanged(difficulty, gameKey);
  }
}

function expireOldOpenTables() {
  const now = Date.now();
  const changed = new Set();
  for (const [listingId, table] of publicOpenTables.entries()) {
    if (now - table.createdAt > 15 * 60 * 1000 || !io.sockets.sockets.get(table.ownerSocketId)) {
      changed.add(`${normalizeBaseGameKey(table.gameKey)}::${table.difficulty}`);
      publicOpenTables.delete(listingId);
    }
  }
  for (const item of changed) {
    const [gameKey, difficulty] = item.split("::");
    emitRoomLobbyChanged(difficulty, gameKey);
  }
}

const PRIVATE_ROOM_TTL_MS = Number(
  process.env.PRIVATE_ROOM_TTL_MS ||
    15 * 60 * 1000
);

// Normal ikili oyunda bağlantı kurtarma penceresi kesin olarak 1 dakikadır.
// Ortam değişkeniyle uzatılamaz; Android ve sunucu aynı authoritative süreyi kullanır.
const ROOM_RECONNECT_TIMEOUT_MS = 60 * 1000;

const TWO_PLAYER_PREPARE_MS = Number(
  process.env.TWO_PLAYER_PREPARE_MS ||
    10 * 1000
);

const TOURNAMENT_PREPARE_MS = 5 * 1000;

const RESOLVED_ROOM_TTL_MS = Number(
  process.env.RESOLVED_ROOM_TTL_MS ||
    10 * 60 * 1000
);

function normalizeMatchGameKey(value) {
  const raw = String(value || "target_number").trim().toLowerCase().slice(0, 96);
  const base = normalizeBaseGameKey(raw);
  if (/_tournament(?:_stage_\d+)?$/i.test(raw)) return `${base}_tournament`;
  if (/_hundred(?:_stage_\d+)?$/i.test(raw)) return `${base}_hundred`;
  return base;
}

function queueKey(gameKey, difficulty) {
  return `${String(
    gameKey || "default"
  )}::${String(
    difficulty || "default"
  )}`;
}

function safePlayerId(value, fallback = "") {
  const cleaned = String(
    value || fallback || ""
  )
    .trim()
    .replace(/[^a-zA-Z0-9_.:-]/g, "")
    .slice(0, 96);

  return (
    cleaned ||
    String(fallback || "")
      .trim()
      .slice(0, 96)
  );
}

function matchmakingPlayerKey(playerId) {
  const secret = SESSION_SECRET || "target-number-matchmaking";
  return crypto
    .createHmac("sha256", secret)
    .update(String(playerId || ""))
    .digest("base64url")
    .slice(0, 32);
}

function safePlayer(
  rawPlayer,
  fallbackId = ""
) {
  const id = safePlayerId(
    rawPlayer?.id,
    fallbackId
  );

  const name =
    String(rawPlayer?.name || "Oyuncu")
      .trim()
      .slice(0, 24) || "Oyuncu";

  const country = String(
    rawPlayer?.country || ""
  )
    .trim()
    .toUpperCase()
    .slice(0, 3);

  return {
    id,
    name,
    country,
  };
}

function normalizeRoomCode(value) {
  return String(value || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "")
    .slice(0, 6);
}

function generateRoomCode() {
  const alphabet =
    "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  let code = "";

  for (let i = 0; i < 6; i += 1) {
    code += alphabet[
      crypto.randomInt(
        0,
        alphabet.length
      )
    ];
  }

  return code;
}

function generateUniqueRoomCode() {
  for (
    let attempt = 0;
    attempt < 32;
    attempt += 1
  ) {
    const code = generateRoomCode();

    if (!privateRooms.has(code)) {
      return code;
    }
  }

  return crypto
    .randomBytes(4)
    .toString("hex")
    .toUpperCase()
    .slice(0, 6);
}

function roomParticipants(room) {
  return Object.values(
    room?.participants || {}
  );
}

function getParticipant(room, playerId) {
  if (!room || !playerId) {
    return null;
  }

  return (
    room.participants[playerId] ||
    null
  );
}

function getOpponentParticipant(
  room,
  playerId
) {
  return (
    roomParticipants(room).find(
      (participant) =>
        participant.playerId !== playerId
    ) || null
  );
}

function clearParticipantReconnectTimeout(participant) {
  if (participant?.timeoutHandle) {
    clearTimeout(participant.timeoutHandle);
    participant.timeoutHandle = null;
  }
}

function clearDigitAttackFlowTimeout(participant) {
  if (participant?.digitAttackFlowHandle) {
    clearTimeout(participant.digitAttackFlowHandle);
    participant.digitAttackFlowHandle = null;
  }
}

function clearParticipantTimeout(participant) {
  clearParticipantReconnectTimeout(participant);
  clearDigitAttackFlowTimeout(participant);
}

function clearRoomTimeouts(room) {
  roomParticipants(room).forEach(
    clearParticipantTimeout
  );
  if (room?.deadlineHandle) {
    clearTimeout(room.deadlineHandle);
    room.deadlineHandle = null;
  }
  if (room?.botFinishHandle) {
    clearTimeout(room.botFinishHandle);
    room.botFinishHandle = null;
  }
}

function attachSocketToRoom(
  socket,
  room,
  playerId
) {
  const participant = getParticipant(
    room,
    playerId
  );

  if (!participant) return;

  participant.socketId = socket.id;
  participant.connected = true;

  socket.join(room.roomId);

  activeRooms.set(socket.id, {
    roomId: room.roomId,
    playerId,
  });
}

function clearParticipantAwayState(
  room,
  playerId
) {
  const participant = getParticipant(
    room,
    playerId
  );

  if (!participant) return;

  clearParticipantTimeout(participant);

  participant.connected = true;
  participant.awaySince = null;
  participant.backgrounded = false;
  participant.reconnectDeadlineAt = null;
}

function markRoomResolved(
  room,
  reason,
  winnerPlayerId,
  loserPlayerId
) {
  if (!room || room.resolved) return;

  room.resolved = true;
  room.resolvedReason = reason;

  room.winnerPlayerId =
    winnerPlayerId || null;

  room.loserPlayerId =
    loserPlayerId || null;

  room.resolvedAt = Date.now();

  clearRoomTimeouts(room);
}

async function resolveRoomByGameDeadline(roomId) {
  const room = realtimeRooms.get(roomId);
  if (!room || room.resolved) return;

  const participants = roomParticipants(room);
  markRoomResolved(room, "game_deadline", null, null);

  try {
    if (!room.isFriend && String(room.gameKey || "").endsWith("_tournament")) {
      const states = await Promise.all(
        participants.map((participant) =>
          applyTournamentOutcome(participant.playerId, false, participant.tournamentStage, normalizeBaseGameKey(room.gameKey))
        )
      );
      participants.forEach((participant, index) => {
        const participantSocket = participant.socketId
          ? io.sockets.sockets.get(participant.socketId)
          : null;
        if (participantSocket && states[index]) {
          participantSocket.emit("authoritative_tournament", states[index]);
        }
      });
    } else if (!room.isFriend && !String(room.gameKey || "").endsWith("_tournament") && !String(room.gameKey || "").endsWith("_hundred")) {
      const reward = Math.max(minimumTwoPlayerStake(room.difficulty), Number(room.stakePoints || 0));
      const states = await Promise.all(
        participants.map((participant) =>
          applyAuthoritativeScoreDelta(participant.playerId, -reward, 0, 0, normalizeBaseGameKey(room.gameKey))
        )
      );
      participants.forEach((participant, index) => {
        const participantSocket = participant.socketId
          ? io.sockets.sockets.get(participant.socketId)
          : null;
        if (participantSocket && states[index]) {
          participantSocket.emit("authoritative_reward", states[index]);
        }
      });
    }
    await Promise.all(
      participants.map((participant) =>
        recordTaskGameEvent(
          participant.playerId,
          `room:${room.roomId}`,
          normalizeBaseGameKey(room.gameKey),
          true,
          false
        )
      )
    );
    room.awardedAt = Date.now();
  } catch (error) {
    console.error("realtime game deadline reward error:", error);
  }

  realtimeLog("Realtime match deadline reached:", roomId, room.gameKey);
}

function reconnectProtectedByOpponentTerminalLoss(room, participant) {
  return Boolean(
    room && participant &&
    room.reconnectNoPenaltyPlayerIds instanceof Set &&
    room.reconnectNoPenaltyPlayerIds.has(participant.playerId)
  );
}

function reconnectTimeoutShouldBeNoPenalty(room, participant, opponent) {
  if (!room || !participant) return false;
  if (reconnectProtectedByOpponentTerminalLoss(room, participant)) return true;

  // Karşı tarafın bağlantısı da geçici olarak kopmuşsa iki ayrı disconnect yarışından
  // aynı oyuncuya iki kez ceza üretme. Gerçek terminal ayrılışlar zaten oda sonucu ile
  // veya reconnectProtectedByOpponentTerminalLoss korumasıyla kesinleştirilir.
  if (!opponent) return true;
  if (opponent.isBot !== true && (
    opponent.connected === false ||
    opponent.awaySince != null ||
    opponent.backgrounded === true
  )) return true;

  return false;
}

function resolveRoomByAwayTimeout(
  roomId,
  loserPlayerId
) {
  const room = realtimeRooms.get(roomId);

  if (!room || room.resolved) return;

  const loser = getParticipant(
    room,
    loserPlayerId
  );

  const opponent =
    getOpponentParticipant(
      room,
      loserPlayerId
    );

  if (!loser || loser.finishedAt) return;

  // Uygulama kapanırken Android socket'i hemen düşürmeyebilir; yalnız player_backgrounded
  // gelip 60 sn reconnect timeout'u çalışabilir. İlk el için oyuncu henüz gerçek oyun ekranına
  // geçtiğini match_play_started ile onaylamadıysa bu timeout mağlubiyet/puan cezası değildir.
  if (
    isInitialTwoPlayerPreparation(room, loser) &&
    opponent &&
    !opponent.finishedAt
  ) {
    markRoomResolved(room, "prestart_timeout_cancelled", null, null);
    loser.connected = false;
    loser.socketId = null;
    loser.awaySince = null;
    loser.backgrounded = false;
    loser.reconnectDeadlineAt = null;

    refundInitialTwoPlayerPreparationRights(room)
      .catch((error) => {
        console.error("prestart timeout game-right refund error:", error);
      });

    const opponentSocket = opponent.socketId
      ? io.sockets.sockets.get(opponent.socketId)
      : null;
    if (opponentSocket) {
      opponentSocket.emit("opponent_left", {
        roomId,
        reason: "prestart_timeout_cancelled",
      });
    }
    return;
  }

  if (reconnectProtectedByOpponentTerminalLoss(room, loser)) {
    // Kullanıcı çevrimdışıyken rakip 3 yanlışla/terminal hatayla kaybetmiş veya bot
    // oyundan ayrılmışsa, 60 saniyenin dolması kullanıcının mevcut galibiyetini silmez.
    // Oda hâlâ açıksa kullanıcı maçın kazananı kabul edilir ve masa puanı verilir.
    finishRealtimeMatch(room, loser, "reconnect_timeout_after_opponent_loss")
      .catch((error) => console.error("reconnect protected win reward error:", error));
    const winnerSocket = loser.socketId ? io.sockets.sockets.get(loser.socketId) : null;
    if (winnerSocket) {
      winnerSocket.emit("resume_error", {
        code: "RECONNECT_EXPIRED",
        message: "1 dakikalık yeniden bağlanma süresi doldu. Rakibiniz daha önce kaybettiği için maç kazanıldı.",
        opponentFinishedMs: Number(opponent?.elapsedMs || 0),
        won: true,
        noPenalty: true,
      });
    }
    realtimeLog("Reconnect timeout preserved win:", roomId, loserPlayerId);
    return;
  }

  if (reconnectTimeoutShouldBeNoPenalty(room, loser, opponent)) {
    // İki tarafın bağlantısı aynı anda geçici olarak kopmuşsa ikinci bir mağlubiyet üretme.
    finishRealtimeDraw(room, "reconnect_timeout_no_penalty");
    const loserSocket = loser.socketId ? io.sockets.sockets.get(loser.socketId) : null;
    if (loserSocket) {
      loserSocket.emit("resume_error", {
        code: "RECONNECT_EXPIRED",
        message: "1 dakikalık yeniden bağlanma süresi doldu.",
        opponentFinishedMs: Number(opponent?.elapsedMs || 0),
        noPenalty: true,
      });
    }
    realtimeLog("Reconnect timeout without score penalty:", roomId, loserPlayerId);
    return;
  }

  markRoomResolved(
    room,
    "timeout",
    opponent?.playerId,
    loserPlayerId
  );

  awardRealtimeRoom(room, opponent, loser).catch((error) => {
    console.error("realtime timeout reward error:", error);
  });

  const opponentSocket =
    opponent?.socketId
      ? io.sockets.sockets.get(
          opponent.socketId
        )
      : null;

  if (
    opponentSocket &&
    !opponent.finishedAt
  ) {
    opponentSocket.emit(
      "opponent_left",
      {
        roomId,
        reason: "timeout",
      }
    );
  }

  const loserSocket = loser.socketId
    ? io.sockets.sockets.get(
        loser.socketId
      )
    : null;

  if (loserSocket) {
    loserSocket.emit(
      "resume_error",
      {
        code: "RECONNECT_EXPIRED",
        message:
          "1 dakika içinde oyuna dönmediğiniz için mağlup sayıldınız.",
        opponentFinishedMs: Number(
          opponent?.elapsedMs || 0
        ),
        won: false,
      }
    );
  }

  realtimeLog(
    "Reconnect timeout loss:",
    roomId,
    loserPlayerId
  );
}

function scheduleParticipantAwayTimeout(
  room,
  playerId
) {
  const participant = getParticipant(
    room,
    playerId
  );

  if (
    !room ||
    room.resolved ||
    !participant ||
    participant.finishedAt
  ) {
    return;
  }

  if (!participant.awaySince) {
    participant.awaySince = Date.now();
  }

  participant.reconnectDeadlineAt =
    participant.awaySince +
    ROOM_RECONNECT_TIMEOUT_MS;

  clearParticipantReconnectTimeout(participant);

  const waitMs = Math.max(
    0,
    participant.reconnectDeadlineAt -
      Date.now()
  );

  participant.timeoutHandle =
    setTimeout(() => {
      resolveRoomByAwayTimeout(
        room.roomId,
        playerId
      );
    }, waitMs);

  if (
    typeof participant.timeoutHandle
      .unref === "function"
  ) {
    participant.timeoutHandle.unref();
  }
}


function digitAttackResumeFlowState(room, participant) {
  if (!room || !participant || normalizeBaseGameKey(room.gameKey) !== "digit_attack") return null;
  if (!isDigitAttackPuzzleEncodingValid(room.puzzle)) return null;

  const checkpoint = participant.resumeCheckpoint &&
    participant.resumeCheckpoint.roundIndex === room.roundIndex &&
    participant.resumeCheckpoint.gameKey === "digit_attack"
      ? participant.resumeCheckpoint
      : null;
  const slots = Array.isArray(checkpoint?.board?.numberSlots)
    ? checkpoint.board.numberSlots
    : null;

  if (slots && slots.length >= 5 + DIGIT_ATTACK_WAVE_COUNT) {
    const count = Number(slots[0]);
    const waveStartedElapsedMs = Number(slots[4]);
    if (Number.isSafeInteger(count) && count >= 0 && count <= DIGIT_ATTACK_WAVE_COUNT &&
        Number.isSafeInteger(waveStartedElapsedMs) && waveStartedElapsedMs >= 0) {
      const choices = slots.slice(5, 5 + count).map(Number);
      if (choices.length === count && choices.every((lane) => Number.isInteger(lane) && lane >= 0 && lane <= 2)) {
        const evaluated = choices.length > 0
          ? digitAttackEvaluateAnswer(room.puzzle, { choices })
          : { terminal: false, won: false, correct: 0, mistakes: 0 };
        if (evaluated) {
          return {
            choices,
            correct: Number(evaluated.correct || 0),
            mistakes: Number(evaluated.mistakes || 0),
            terminal: evaluated.terminal === true,
            won: evaluated.won === true,
            waveStartedElapsedMs,
            // waveStartedElapsedMs maç başlangıcına göre tutulur. Böylece bağlantı örneğin
            // dalganın 3. saniyesinde koparsa ilk otomatik temas yeniden 4,5 saniye beklemez;
            // o dalganın kalan yaklaşık 1,5 saniyesi sonra gerçekleşir. Ağ gecikmesi yüzünden
            // geleceğe taşınmaması için checkpoint alma zamanı üst sınır olarak kullanılır.
            waveStartedServerAtMillis: (() => {
              const roomStart = Number(room.startsAtMillis || room.createdAt || Date.now());
              const derivedStart = roomStart + waveStartedElapsedMs;
              const receivedAt = Number(checkpoint.updatedAtMillis || Date.now());
              return Math.max(roomStart, Math.min(derivedStart, receivedAt));
            })(),
          };
        }
      }
    }
  }

  return {
    choices: [],
    correct: 0,
    mistakes: 0,
    terminal: false,
    won: false,
    waveStartedElapsedMs: 0,
    waveStartedServerAtMillis: Number(room.startsAtMillis || room.createdAt || Date.now()),
  };
}

function writeDigitAttackResumeFlowCheckpoint(
  room,
  participant,
  choices,
  waveStartedElapsedMs,
  waveStartedServerAtMillis
) {
  const evaluated = choices.length > 0
    ? digitAttackEvaluateAnswer(room.puzzle, { choices })
    : { terminal: false, won: false, correct: 0, mistakes: 0 };
  if (!evaluated) return null;

  const numberSlots = [
    choices.length,
    Number(evaluated.correct || 0),
    Number(evaluated.mistakes || 0),
    1, // Kullanıcı yokken alttaki taş merkezde kalır.
    Math.max(0, Math.min(2_147_483_647, Math.floor(Number(waveStartedElapsedMs || 0)))),
  ];
  for (let index = 0; index < DIGIT_ATTACK_WAVE_COUNT; index += 1) {
    numberSlots.push(index < choices.length ? choices[index] : null);
  }

  participant.resumeCheckpoint = {
    roundIndex: room.roundIndex,
    gameKey: "digit_attack",
    // This timestamp intentionally represents the current wave start, not merely write time.
    // It lets subsequent away-flow ticks keep the original cadence even if Node wakes late.
    updatedAtMillis: Math.floor(Number(waveStartedServerAtMillis || Date.now())),
    board: { numberSlots, operatorSlots: [] },
  };
  return evaluated;
}

function scheduleDigitAttackAwayFlow(room, playerId) {
  if(room && normalizeBaseGameKey(room.gameKey)==="number_route") return scheduleRouteAway(room,playerId);
  const participant = getParticipant(room, playerId);
  if (!room || room.resolved || !participant || participant.isBot || participant.finishedAt) return;
  if (normalizeBaseGameKey(room.gameKey) !== "digit_attack") return;
  if (!participant.awaySince && participant.backgrounded !== true) return;

  clearDigitAttackFlowTimeout(participant);
  const state = digitAttackResumeFlowState(room, participant);
  if (!state || state.terminal) return;

  const impactAtMillis = state.waveStartedServerAtMillis + DIGIT_ATTACK_FLOW_WAVE_MS;
  const waitMs = Math.max(0, impactAtMillis - Date.now());
  participant.digitAttackFlowHandle = setTimeout(() => {
    participant.digitAttackFlowHandle = null;
    if (room.resolved || participant.finishedAt || (!participant.awaySince && participant.backgrounded !== true)) return;

    const latest = digitAttackResumeFlowState(room, participant);
    if (!latest || latest.terminal) return;
    const choices = latest.choices.slice();
    if (choices.length >= DIGIT_ATTACK_WAVE_COUNT) return;

    // No touch while the player is away: the centered lower tile automatically meets lane 1.
    choices.push(1);
    const nextWaveElapsedMs = latest.waveStartedElapsedMs + DIGIT_ATTACK_FLOW_WAVE_MS;
    const nextWaveServerAtMillis = latest.waveStartedServerAtMillis + DIGIT_ATTACK_FLOW_WAVE_MS;
    const evaluated = writeDigitAttackResumeFlowCheckpoint(
      room,
      participant,
      choices,
      nextWaveElapsedMs,
      nextWaveServerAtMillis
    );
    if (!evaluated) return;

    const eventElapsedMs = Math.max(
      1,
      nextWaveServerAtMillis - Number(room.startsAtMillis || room.createdAt || nextWaveServerAtMillis)
    );
    if (evaluated.terminal) {
      if (evaluated.won) {
        registerRealtimeRoundFinish(room, participant, eventElapsedMs);
      } else {
        registerRealtimeRoundLoss(room, participant, eventElapsedMs, "digit_attack_away_three_mistakes");
      }
      return;
    }

    scheduleDigitAttackAwayFlow(room, participant.playerId);
  }, waitMs);
  participant.digitAttackFlowHandle.unref?.();
}

function emitToRoomParticipant(participant, eventName, payload) {
  if (!participant?.socketId) return;
  const targetSocket = io.sockets.sockets.get(participant.socketId);
  if (targetSocket) targetSocket.emit(eventName, payload);
}

function realtimeRoundWinner(room, first, second) {
  const roundLimitMs = gameDefinition(room?.gameKey).roundDurationMs;
  const firstElapsed = Number(first?.roundElapsedMs ?? roundLimitMs);
  const secondElapsed = Number(second?.roundElapsedMs ?? roundLimitMs);
  if (firstElapsed < secondElapsed) return first;
  if (secondElapsed < firstElapsed) return second;
  return String(first?.playerId || "").localeCompare(String(second?.playerId || "")) <= 0 ? first : second;
}

function realtimeMatchWinner(room) {
  const participants = roomParticipants(room);
  if (participants.length !== 2) return participants[0] || null;
  const [first, second] = participants;
  if (room.roundCount === 3) {
    if (first.roundWins >= 2) return first;
    if (second.roundWins >= 2) return second;
  }
  if (room.roundIndex + 1 < room.roundCount) return null;
  if (first.roundWins !== second.roundWins) return first.roundWins > second.roundWins ? first : second;
  if (first.totalElapsedMs !== second.totalElapsedMs) {
    return first.totalElapsedMs < second.totalElapsedMs ? first : second;
  }
  return String(first.playerId).localeCompare(String(second.playerId)) <= 0 ? first : second;
}

async function recordMergeRealtimeScores(room) {
  if (!pool || !isRealtimeScoreBasedGameKey(room?.gameKey)) return;
  const realParticipants = roomParticipants(room).filter((item) => !item.isBot);
  if (realParticipants.length === 0) return;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const participant of realParticipants) {
      await recordTwoPlayerScoreInTransaction(client, participant.playerId, Number(participant.roundScore || 0), normalizeBaseGameKey(room.gameKey));
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("merge_5120 score profile error:", error);
  } finally { client.release(); }
}


async function markRealtimeRoomPlayed(room) {
  if (!pool || !room) return;
  const participants = roomParticipants(room).filter((item) => item && !item.isBot);
  if (participants.length === 0) return;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const participant of participants) {
      await markGamePlayedInTransaction(client, participant.playerId, room.gameKey);
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

function finishRealtimeDraw(room, reason = "draw") {
  if (!room || room.resolved) return;
  markRoomResolved(room, reason, null, null);
  markRealtimeRoomPlayed(room).catch(() => {});
  recordMergeRealtimeScores(room).catch(() => {});
  roomParticipants(room).forEach((participant) => {
    const opponent = getOpponentParticipant(room, participant.playerId);
    emitToRoomParticipant(participant, "match_completed", {
      roomId: room.roomId, won: null, myRoundWins: Number(participant.roundWins || 0),
      opponentRoundWins: Number(opponent?.roundWins || 0),
      myTotalElapsedMs: Number(participant.totalElapsedMs || 0), opponentTotalElapsedMs: Number(opponent?.totalElapsedMs || 0),
      myScore: Math.max(0, Number(participant.roundScore || 0)), opponentScore: Math.max(0, Number(opponent?.roundScore || 0))
    });
  });
}

async function finishRealtimeMatch(room, winner, reason = "rounds_completed") {
  if (!room || room.resolved || !winner) return;
  const loser = getOpponentParticipant(room, winner.playerId);
  markRoomResolved(room, reason, winner.playerId, loser?.playerId);
  if (isRealtimeScoreBasedGameKey(room.gameKey)) recordMergeRealtimeScores(room).catch(() => {});

  // Puan/XP otoritesi önce kesinleşir ve authoritative_reward istemciye gönderilir.
  // Böylece özellikle mağlubiyette puan düşüşü sonuç ekranından sonra gecikmez.
  try {
    await awardRealtimeRoom(room, winner, loser);
  } catch (error) {
    console.error("realtime reward error:", error);
  }

  roomParticipants(room).forEach((participant) => {
    const opponent = getOpponentParticipant(room, participant.playerId);
    emitToRoomParticipant(participant, "match_completed", {
      roomId: room.roomId,
      won: participant.playerId === winner.playerId,
      myRoundWins: Number(participant.roundWins || 0),
      opponentRoundWins: Number(opponent?.roundWins || 0),
      myTotalElapsedMs: Number(participant.totalElapsedMs || 0),
      opponentTotalElapsedMs: Number(opponent?.totalElapsedMs || 0),
      myScore: isRealtimeScoreBasedGameKey(room.gameKey) ? Math.max(0, Number(participant.roundScore || 0)) : null,
      opponentScore: isRealtimeScoreBasedGameKey(room.gameKey) ? Math.max(0, Number(opponent?.roundScore || 0)) : null,
    });
  });
}

function scheduleRealtimeRound(room, prepareMs = 3_000) {
  if (!room || room.resolved) return;
  if (room.deadlineHandle) clearTimeout(room.deadlineHandle);
  if (room.botFinishHandle) clearTimeout(room.botFinishHandle);

  room.puzzle = room.puzzles[room.roundIndex] || (
    room.isFriend || String(room.gameKey || "").endsWith("_tournament") || String(room.gameKey || "").endsWith("_hundred")
      ? generatePuzzleForGame(room.gameKey, room.difficulty)
      : generateTwoPlayerPuzzleForGame(room.gameKey, room.difficulty)
  );
  const safePrepareMs = Math.max(0, Math.min(Number(prepareMs || 0), 30_000));
  room.startsAtMillis = Date.now() + safePrepareMs;

  roomParticipants(room).forEach((participant) => {
    participant.finishedAt = null;
    participant.elapsedMs = null;
    participant.roundElapsedMs = null;
    participant.finishedRoundIndex = null;
    participant.roundScore = null;
    participant.progressState = null;
    // Generic reconnect checkpoint is per-round and latest-only; a new round must never
    // inherit the previous round's board.
    participant.resumeCheckpoint = null;
  });

  const roundLimitMs = gameDefinition(room.gameKey).roundDurationMs;
  room.deadlineHandle = setTimeout(() => {
    if (room.resolved) return;
    const scoreBased = isRealtimeScoreBasedGameKey(room.gameKey);
    roomParticipants(room).forEach((participant) => {
      if (participant.finishedRoundIndex !== room.roundIndex) {
        participant.finishedAt = Date.now();
        participant.elapsedMs = roundLimitMs;
        participant.roundElapsedMs = roundLimitMs;
        participant.finishedRoundIndex = room.roundIndex;
        if (scoreBased && participant.roundScore == null) participant.roundScore = 0;
      }
    });
    resolveRealtimeRound(room);
  }, safePrepareMs + roundLimitMs + (isRealtimeScoreBasedGameKey(room.gameKey) ? 2_000 : 0));
  if (typeof room.deadlineHandle.unref === "function") room.deadlineHandle.unref();

  if (["digit_attack","number_route"].includes(normalizeBaseGameKey(room.gameKey))) {
    roomParticipants(room).forEach((participant) => {
      if (!participant.isBot && (participant.awaySince || participant.backgrounded === true)) {
        scheduleDigitAttackAwayFlow(room, participant.playerId);
      }
    });
  }

  const botParticipant = roomParticipants(room).find((participant) => participant.isBot);
  room.activeBotPlan = null;
  if (botParticipant) {
    const botPlan = normalizeBaseGameKey(room.gameKey)==="factor_blocks" && String(room.gameKey || "").endsWith("_tournament") ? f15BlockPlan({},roomParticipants(room).find(p=>!p.isBot)?.tournamentStage || 1) : ["shape_logic","mine_field","compass_turn","target_range"].includes(normalizeBaseGameKey(room.gameKey)) && String(room.gameKey || "").endsWith("_tournament")
      ? (normalizeBaseGameKey(room.gameKey)==="mine_field"?mineWrongPlan:normalizeBaseGameKey(room.gameKey)==="compass_turn"?compassWrongPlan:normalizeBaseGameKey(room.gameKey)==="target_range"?rangeWrongPlan:shapeWrongPlan)({},roomParticipants(room).find(p=>!p.isBot)?.tournamentStage || 1)
      : createGameAwareBotPlan(
          room.gameKey,
          room.difficulty,
          room.botFinishProfile || {},
          String(room.gameKey || "").endsWith("_tournament") ? "tournament" : "two_player"
        );
    room.activeBotPlan = botPlan;
    if(["number_route","shape_logic","mine_field","compass_turn","target_range"].includes(normalizeBaseGameKey(room.gameKey)) && botPlan.finishMs==null && botPlan.leaveMs==null)return;
    const botLeaveMs = botPlanTimeMs(botPlan.leaveMs);
    const botElapsedMs = botLeaveMs !== null
      ? Math.min(botLeaveMs, Math.max(1, roundLimitMs - 1))
      : (botPlan.finishMs == null
          ? Math.max(1, roundLimitMs - 1)
          : Math.min(botPlan.finishMs, Math.max(1, roundLimitMs - 1)));
    room.botFinishHandle = setTimeout(() => {
      if (botLeaveMs !== null) {
        // Bot kullanıcı reconnect ekranındayken ayrılmışsa bu gerçek bir rakip kaybıdır.
        // registerRealtimeRoundLoss ayrıca reconnectNoPenaltyPlayerIds korumasını işaretler.
        registerRealtimeRoundLoss(room, botParticipant, botElapsedMs, "bot_left");
      } else if (botPlan.wrongRoute === true || botPlan.forcedLoss === true) {
        registerRealtimeRoundLoss(
          room, botParticipant,
          botElapsedMs,
          botPlan.forcedLoss === true ? (botPlan.forcedLossReason || "bot_three_mistakes") : "bot_wrong_route"
        );
      } else {
        // 729/Rakam Avı dahil ilk-bitiren botu kendi planlanmış finishMs anında tamamlar.
        registerRealtimeRoundFinish(room, botParticipant, botElapsedMs);
      }
    }, safePrepareMs + botElapsedMs);
    if (typeof room.botFinishHandle.unref === "function") room.botFinishHandle.unref();
  }
}

function registerRealtimeRoundFinish(room, participant, elapsedMs) {
  if (!room || !participant || room.resolved) return;
  if (participant.finishedRoundIndex === room.roundIndex) return;
  const safeElapsedMs = Math.max(1, Math.min(Number(elapsedMs || 1), gameDefinition(room.gameKey).roundDurationMs));
  participant.finishedAt = Date.now();
  participant.elapsedMs = safeElapsedMs;
  participant.roundElapsedMs = safeElapsedMs;
  participant.finishedRoundIndex = room.roundIndex;
  clearParticipantAwayState(room, participant.playerId);

  const opponent = getOpponentParticipant(room, participant.playerId);
  emitToRoomParticipant(opponent, "opponent_finished", {
    roomId: room.roomId,
    elapsedMs: safeElapsedMs,
    roundIndex: room.roundIndex,
    roundCount: room.roundCount,
  });

  // Her el bir yarış olarak çalışır: doğru sonucu ilk gönderen oyuncu eli anında kazanır.
  // Özellikle 2 elli maçlarda daha önce 1-1 beraberliğini gerçek toplam süreyle çözmek
  // için ikinci oyuncunun da bitirmesi bekleniyordu. Bu bekleme kaldırıldı.
  // Eli henüz bitirmemiş rakibe o el için süre limiti yazılır; böylece 1-1 durumda
  // beraberlik bozucu toplam süre hesabı yine deterministik kalır ve kazanan ellerdeki
  // gerçek bitirme hızlarını karşılaştırır.
  const unfinishedOpponent = getOpponentParticipant(room, participant.playerId);
  if (unfinishedOpponent && unfinishedOpponent.finishedRoundIndex !== room.roundIndex) {
    unfinishedOpponent.finishedAt = Date.now();
    unfinishedOpponent.elapsedMs = gameDefinition(room.gameKey).roundDurationMs;
    unfinishedOpponent.roundElapsedMs = gameDefinition(room.gameKey).roundDurationMs;
    unfinishedOpponent.finishedRoundIndex = room.roundIndex;
  }
  resolveRealtimeRound(room);
}

function registerRealtimeRoundScore(room, participant, scoreValue, elapsedMs) {
  if (!room || !participant || room.resolved) return;
  if (participant.finishedRoundIndex === room.roundIndex) return;
  const roundLimitMs = gameDefinition(room.gameKey).roundDurationMs;
  const safeScore = safeScoreNumber(scoreValue);
  participant.roundScore = safeScore;
  participant.finishedAt = Date.now();
  participant.elapsedMs = Math.max(1, Math.min(Number(elapsedMs || roundLimitMs), roundLimitMs));
  participant.roundElapsedMs = roundLimitMs;
  participant.finishedRoundIndex = room.roundIndex;
  clearParticipantAwayState(room, participant.playerId);
  const opponent = getOpponentParticipant(room, participant.playerId);
  emitToRoomParticipant(opponent, "opponent_finished", {
    roomId: room.roomId, elapsedMs: roundLimitMs, roundIndex: room.roundIndex, roundCount: room.roundCount, score: safeScore
  });
  resolveRealtimeRound(room);
}

function registerRealtimeRoundLoss(room, loser, elapsedMs, reason = "wrong_answer") {
  if (!room || !loser || room.resolved) return;
  if (loser.finishedRoundIndex === room.roundIndex) return;

  const roundLimitMs = gameDefinition(room.gameKey).roundDurationMs;
  const safeElapsedMs = Math.max(1, Math.min(Number(elapsedMs || 1), roundLimitMs));
  const winner = getOpponentParticipant(room, loser.playerId);
  if (!winner) return;

  // Yanlış cevap/rota gönderen oyuncu eli o anda kaybeder. Beraberlik bozucu toplam süre
  // deterministik kalsın diye kaybedene tur limiti, kazanana olay anındaki gerçek süre yazılır.
  loser.finishedAt = Date.now();
  loser.elapsedMs = roundLimitMs;
  loser.roundElapsedMs = roundLimitMs;
  loser.finishedRoundIndex = room.roundIndex;
  clearParticipantAwayState(room, loser.playerId);

  winner.wonRoundBecauseOpponentWrongAnswer = true;

  // Reconnect sırasında kullanıcı oyunda değilken rakip 3 yanlış hakkını doldurup
  // kaybetmişse (veya realtime bot ayrılmışsa), sonraki "Yeniden bağlan: Hayır"
  // cevabı kullanıcıyı yeniden mağlup edemez. Çok elli maçta bu bilgi round değişse
  // bile oda sonuçlanana kadar korunur.
  const reconnectProtectedLossReasons = new Set([
    "three_mistakes",
    "bot_three_mistakes",
    "digit_attack_away_three_mistakes",
    "bot_left",
  ]);
  if (reconnectProtectedLossReasons.has(String(reason || ""))) {
    if (!(room.reconnectNoPenaltyPlayerIds instanceof Set)) {
      room.reconnectNoPenaltyPlayerIds = new Set();
    }
    room.reconnectNoPenaltyPlayerIds.add(winner.playerId);
  }

  if (winner.finishedRoundIndex !== room.roundIndex) {
    winner.finishedAt = Date.now();
    winner.elapsedMs = safeElapsedMs;
    winner.roundElapsedMs = safeElapsedMs;
    winner.finishedRoundIndex = room.roundIndex;
    clearParticipantAwayState(room, winner.playerId);
  }

  realtimeLog("realtime round loss:", room.roomId, loser.playerId, reason);
  resolveRealtimeRound(room);
}

function resolveRealtimeRound(room) {
  if (!room || room.resolved) return;
  const participants = roomParticipants(room);
  if (participants.length !== 2) return;
  if (!participants.every((item) => item.finishedRoundIndex === room.roundIndex)) return;
  if (room.deadlineHandle) {
    clearTimeout(room.deadlineHandle);
    room.deadlineHandle = null;
  }
  if (room.botFinishHandle) {
    clearTimeout(room.botFinishHandle);
    room.botFinishHandle = null;
  }

  const [first, second] = participants;
  if (isFirstFinishRaceGameKey(room.gameKey)) {
    const roundLimitMs = gameDefinition(room.gameKey).roundDurationMs;
    const firstElapsed = Number(first.roundElapsedMs ?? roundLimitMs);
    const secondElapsed = Number(second.roundElapsedMs ?? roundLimitMs);
    // Hedefi iki oyuncu da süre içinde tamamlayamadıysa kimlik sırasına göre sahte kazanan üretme.
    if (firstElapsed >= roundLimitMs && secondElapsed >= roundLimitMs) {
      first.totalElapsedMs += roundLimitMs;
      second.totalElapsedMs += roundLimitMs;
      finishRealtimeDraw(room, "target_not_reached");
      return;
    }
  }
  if (isRealtimeScoreBasedGameKey(room.gameKey)) {
    const firstScore = Math.max(0, Number(first.roundScore || 0));
    const secondScore = Math.max(0, Number(second.roundScore || 0));
    first.totalElapsedMs += gameDefinition(room.gameKey).roundDurationMs;
    second.totalElapsedMs += gameDefinition(room.gameKey).roundDurationMs;
    if (firstScore === secondScore) {
      finishRealtimeDraw(room, "score_draw");
    } else {
      finishRealtimeMatch(room, firstScore > secondScore ? first : second, "higher_score");
    }
    return;
  }
  const roundWinner = realtimeRoundWinner(room, first, second);
  roundWinner.roundWins += 1;
  participants.forEach((participant) => {
    participant.totalElapsedMs += Number(participant.roundElapsedMs || gameDefinition(room.gameKey).roundDurationMs);
  });

  participants.forEach((participant) => {
    const opponent = getOpponentParticipant(room, participant.playerId);
    emitToRoomParticipant(participant, "round_result", {
      roomId: room.roomId,
      roundIndex: room.roundIndex,
      roundCount: room.roundCount,
      myRoundWins: participant.roundWins,
      opponentRoundWins: opponent?.roundWins || 0,
      myElapsedMs: participant.roundElapsedMs,
      opponentElapsedMs: opponent?.roundElapsedMs || 0,
      wonRound: participant.playerId === roundWinner.playerId,
    });
  });

  const matchWinner = realtimeMatchWinner(room);
  if (matchWinner) {
    finishRealtimeMatch(room, matchWinner);
    return;
  }

  room.roundIndex += 1;
  scheduleRealtimeRound(room, 3_000);
  participants.forEach((participant) => {
    const opponent = getOpponentParticipant(room, participant.playerId);
    emitToRoomParticipant(participant, "next_round", {
      roomId: room.roomId,
      puzzle: room.puzzle,
      roundIndex: room.roundIndex,
      roundCount: room.roundCount,
      startsAtMillis: room.startsAtMillis,
      myRoundWins: participant.roundWins,
      opponentRoundWins: opponent?.roundWins || 0,
    });
  });
}

function createRealtimeRoom(
  socket,
  player,
  opponentSocket,
  opponentPlayer,
  gameKey,
  difficulty,
  puzzle,
  tournamentStage = null,
  opponentTournamentStage = null,
  stakePoints = 0,
  matchMode = "quick",
  prepareMs = 0,
  roundCountValue = 1,
  suppliedPuzzles = null,
  botFinishProfile = null
) {
  const roomId = typeof crypto.randomUUID === "function"
    ? crypto.randomUUID()
    : crypto.randomBytes(16).toString("hex");

  const createdAt = Date.now();
  const baseGameKey = normalizeBaseGameKey(gameKey);
  const roundCount = (String(gameKey || "").endsWith("_tournament") || isFirstFinishRaceGameKey(baseGameKey))
    ? 1
    : normalizeRoundCount(roundCountValue);
  const puzzles = Array.isArray(suppliedPuzzles) && suppliedPuzzles.length >= roundCount
    ? suppliedPuzzles.slice(0, roundCount)
    : [puzzle, ...Array.from({ length: Math.max(0, roundCount - 1) }, () =>
        String(gameKey || "").endsWith("_tournament") || String(gameKey || "").endsWith("_hundred")
          ? generatePuzzleForGame(gameKey, difficulty)
          : generateTwoPlayerPuzzleForGame(gameKey, difficulty)
      )];
  const room = {
    roomId,
    gameKey,
    difficulty: secureDifficulty(difficulty),
    puzzle: puzzles[0],
    puzzles,
    roundCount,
    roundIndex: 0,
    // Savunma katmanı: hangi giriş yolu kullanılırsa kullanılsın normal İkili masa
    // değeri 10 milyonu aşamaz. Turnuva/arkadaş odalarında stake zaten 0'dır.
    stakePoints: Math.min(
      TWO_PLAYER_MAX_TABLE_STAKE,
      Math.max(0, Math.floor(Number(stakePoints || 0)))
    ),
    matchMode: safeText(matchMode, "quick", 32),
    createdAt,
    startsAtMillis: createdAt,
    resolved: false,
    resolvedReason: null,
    resolvedAt: null,
    winnerPlayerId: null,
    loserPlayerId: null,
    isFriend: false,
    awardedAt: null,
    // İlk el başlamadan iptal/kopma halinde oyun hakkı iadesi tek transaction olarak
    // paylaşılır; aynı anda cancel + HTTP forfeit gelirse ikinci kez hak eklenmez.
    prestartRefundPromise: null,
    deadlineHandle: null,
    botFinishHandle: null,
    // Kullanıcı reconnect ekranındayken rakip zaten oyundan ayrılmış veya
    // 3 yanlış/benzeri terminal kayıpla eli kaybetmişse, daha sonra "Hayır"
    // denildiğinde kullanıcıya hükmen mağlubiyet yazılmaması için korunur.
    reconnectNoPenaltyPlayerIds: new Set(),
    // Hazır oda botlarında oyun-bazlı bitiriş ortalaması ve bot oyun sayacı profile taşınır.
    // 729/Rakam Avı bu ikisini kullanır; diğer oyunların mevcut oyun puanı tabanlı sistemi korunur.
    botFinishProfile: opponentPlayer.isBot === true
      ? normalizeTwoPlayerFinishProfile(botFinishProfile || {})
      : null,

    participants: {
      [player.id]: {
        playerId: player.id,
        socketId: socket.id,
        name: player.name,
        country: player.country,
        isBot: false,
        connected: true,
        awaySince: null,
        backgrounded: false,
        reconnectDeadlineAt: null,
        timeoutHandle: null,
        digitAttackFlowHandle: null,
        // İlk el için puan cezası yalnız istemci gerçekten oyun ekranına geçtiğini
        // match_play_started ile onayladıktan sonra uygulanabilir.
        firstRoundPlayStarted: false,
        finishedAt: null,
        elapsedMs: null,
        roundElapsedMs: null,
        finishedRoundIndex: null,
        roundWins: 0,
        totalElapsedMs: 0,
        resumeCheckpoint: null,
        tournamentStage: tournamentStage == null ? null : Math.max(1, Math.min(Number(tournamentStage || 1), 8)),
      },

      [opponentPlayer.id]: {
        playerId: opponentPlayer.id,
        socketId: opponentSocket?.id || null,
        name: opponentPlayer.name,
        country: opponentPlayer.country,
        isBot: opponentPlayer.isBot === true,
        connected: opponentPlayer.isBot === true || Boolean(opponentSocket),
        awaySince: null,
        backgrounded: false,
        reconnectDeadlineAt: null,
        timeoutHandle: null,
        digitAttackFlowHandle: null,
        // İlk el için puan cezası yalnız istemci gerçekten oyun ekranına geçtiğini
        // match_play_started ile onayladıktan sonra uygulanabilir.
        firstRoundPlayStarted: false,
        finishedAt: null,
        elapsedMs: null,
        roundElapsedMs: null,
        finishedRoundIndex: null,
        roundWins: 0,
        totalElapsedMs: 0,
        resumeCheckpoint: null,
        tournamentStage: opponentTournamentStage == null ? null : Math.max(1, Math.min(Number(opponentTournamentStage || 1), 8)),
      },
    },
  };

  realtimeRooms.set(roomId, room);
  attachSocketToRoom(socket, room, player.id);
  if (opponentSocket) attachSocketToRoom(opponentSocket, room, opponentPlayer.id);
  scheduleRealtimeRound(room, prepareMs);
  return room;
}

function removePrivateRoomsForSocket(
  socketId,
  notify = true
) {
  for (
    const [roomCode, room]
    of privateRooms.entries()
  ) {
    if (
      room.ownerSocketId !== socketId
    ) {
      continue;
    }

    privateRooms.delete(roomCode);

    const ownerSocket =
      io.sockets.sockets.get(socketId);

    if (notify && ownerSocket) {
      ownerSocket.emit(
        "friend_room_closed",
        {
          roomCode,
          reason: "cancelled",
        }
      );
    }
  }
}

function expireOldPrivateRooms() {
  const now = Date.now();

  for (
    const [roomCode, room]
    of privateRooms.entries()
  ) {
    if (
      now - room.createdAt <=
      PRIVATE_ROOM_TTL_MS
    ) {
      continue;
    }

    privateRooms.delete(roomCode);

    const ownerSocket =
      io.sockets.sockets.get(
        room.ownerSocketId
      );

    if (ownerSocket) {
      ownerSocket.emit(
        "friend_room_closed",
        {
          roomCode,
          reason: "expired",
        }
      );
    }
  }
}

function expireResolvedRooms() {
  const now = Date.now();

  for (
    const [roomId, room]
    of realtimeRooms.entries()
  ) {
    if (
      !room.resolved ||
      !room.resolvedAt
    ) {
      continue;
    }

    if (
      now - room.resolvedAt <=
      RESOLVED_ROOM_TTL_MS
    ) {
      continue;
    }

    clearRoomTimeouts(room);
    realtimeRooms.delete(roomId);
  }
}

function removeFromAllQueues(
  socketId,
  playerId = ""
) {
  for (
    const [key, queue]
    of waitingQueues.entries()
  ) {
    const filtered = queue.filter(
      (item) => {
        if (
          item.socketId === socketId
        ) {
          return false;
        }

        if (
          playerId &&
          item.player?.id === playerId
        ) {
          return false;
        }

        return true;
      }
    );

    if (filtered.length === 0) {
      waitingQueues.delete(key);
    } else {
      waitingQueues.set(
        key,
        filtered
      );
    }
  }
}

function getRoomContextBySocket(socket) {
  const active = activeRooms.get(
    socket.id
  );

  if (!active) {
    return {};
  }

  const room = realtimeRooms.get(
    active.roomId
  );

  if (!room) {
    activeRooms.delete(socket.id);
    return {};
  }

  const participant = getParticipant(
    room,
    active.playerId
  );

  const opponent =
    getOpponentParticipant(
      room,
      active.playerId
    );

  return {
    active,
    room,
    participant,
    opponent,
  };
}

function isInitialTwoPlayerPreparation(room, participant = null) {
  if (!room || room.resolved) return false;
  const gameKey = String(room.gameKey || "");
  const participantStartedFirstRound = participant?.firstRoundPlayStarted === true;
  // match_play_started paketi, kullanıcı oyun ekranına geçtiği anda cancel/disconnect ile
  // yarışabilir. Geri sayım sunucu saatine göre bittiyse artık hazırlık aşaması değildir;
  // aksi halde açıkça "Evet, çık" / reconnect "Hayır" diyen oyuncu ücretsiz çıkabiliyordu.
  const firstRoundClockStarted = Date.now() >= Number(room.startsAtMillis || Number.MAX_SAFE_INTEGER);
  return (
    !room.isFriend &&
    !gameKey.endsWith("_tournament") &&
    !gameKey.endsWith("_hundred") &&
    Number(room.roundIndex || 0) === 0 &&
    !participantStartedFirstRound &&
    !firstRoundClockStarted
  );
}

// Oyun hakkı yalnız gerçek oyunculardan tüketilir. Bot participant'ı refund listesine
// katmak PLAYER_STATE_MISSING hatası üretip gerçek oyuncunun hakkının da iade edilmemesine yol açar.
function refundableRealtimeParticipants(room) {
  return roomParticipants(room).filter((item) => item && item.isBot !== true && item.playerId);
}

async function refundInitialTwoPlayerPreparationRights(room) {
  if (!room) return new Map();
  if (room.prestartRefundPromise) return room.prestartRefundPromise;

  const refundPromise = (async () => {
    const participants = roomParticipants(room);
    const refundable = refundableRealtimeParticipants(room);
    const states = await refundConsumedGameRights(
      refundable.map((item) => item.playerId),
      normalizeBaseGameKey(room.gameKey)
    );

    // Socket'i hâlâ bağlı olan oyuncuların ana ekran hak göstergesi de anında güncellensin.
    participants.forEach((item) => {
      const participantSocket = item.socketId
        ? io.sockets.sockets.get(item.socketId)
        : null;
      const state = states.get(item.playerId);
      if (participantSocket && state) {
        participantSocket.emit("authoritative_reward", state);
      }
    });
    return states;
  })();

  room.prestartRefundPromise = refundPromise;
  try {
    return await refundPromise;
  } catch (error) {
    // Geçici DB hatasında sonraki güvenli forfeit isteği yeniden deneyebilsin.
    if (room.prestartRefundPromise === refundPromise) {
      room.prestartRefundPromise = null;
    }
    throw error;
  }
}

function leaveRoomAsCancel(socket) {
  const {
    active,
    room,
    participant,
    opponent,
  } = getRoomContextBySocket(socket);

  if (!active) return;

  if (room && participant) {
    if (
      !room.resolved &&
      !participant.finishedAt &&
      opponent &&
      !opponent.finishedAt
    ) {
      const isFreePreparationExit = isInitialTwoPlayerPreparation(room, participant);

      if (isFreePreparationExit) {
        markRoomResolved(room, "prestart_cancelled", null, null);

        refundInitialTwoPlayerPreparationRights(room)
          .catch((error) => {
            console.error("prestart game-right refund error:", error);
          });

        const opponentSocket = opponent.socketId
          ? io.sockets.sockets.get(opponent.socketId)
          : null;
        if (opponentSocket) {
          opponentSocket.emit("opponent_left", {
            roomId: room.roomId,
            reason: "prestart_cancelled",
          });
        }
      } else {
        markRoomResolved(
          room,
          "cancelled",
          opponent.playerId,
          participant.playerId
        );

        awardRealtimeRoom(room, opponent, participant).catch((error) => {
          console.error("realtime cancel reward error:", error);
        });

        const opponentSocket =
          opponent.socketId
            ? io.sockets.sockets.get(
                opponent.socketId
              )
            : null;

        if (opponentSocket) {
          opponentSocket.emit(
            "opponent_left",
            {
              roomId: room.roomId,
              reason: "cancelled",
            }
          );
        }
      }
    }

    clearParticipantTimeout(
      participant
    );

    participant.connected = false;
    participant.awaySince = null;
    participant.backgrounded = false;
    participant.reconnectDeadlineAt =
      null;
    participant.socketId = null;
  }

  activeRooms.delete(socket.id);
  socket.leave(active.roomId);
}


// Uygulama yeniden açıldıktan sonra oyuncu "Yeniden bağlan: Hayır" dediğinde eski
// socket'in tekrar kurulmasını beklemeden sonucu sunucuda hemen kesinleştirir.
// Normal İkili ve Turnuva gerçek-zamanlı odalarında kullanılır. Normal İkili hazırlık
// süresi bitmediyse mevcut prestart-cancel davranışı korunur; Turnuva ise kendi maç
// sonucu/hak akışını awardRealtimeRoom üzerinden authoritative olarak uygular.
app.post("/game/realtime/forfeit", requireAuth, challengeMutationRateLimit, async (req, res) => {
  if (!requireDatabase(res)) return;
  const roomId = safeText(req.body.roomId, "", 128);
  const requestedGameKey = normalizeBaseGameKey(req.body.gameKey || "target_number");
  if (!roomId) {
    res.status(400).json({ ok: false, message: "roomId zorunlu." });
    return;
  }

  const room = realtimeRooms.get(roomId);
  const participant = room ? getParticipant(room, req.auth.sub) : null;

  try {
    // Oda timeout/cleanup nedeniyle RAM'den kalkmış olsa bile "Hayır" cevabı 404 ile
    // istemciyi eski puanda bırakmasın. DB'deki authoritative puanı hemen döndür.
    if (!room || !participant) {
      const state = await readAuthoritativePlayerStateReadMostly(req.auth.sub, requestedGameKey);
      res.json({ ok: true, gameKey: requestedGameKey, alreadyResolved: true, ...state });
      return;
    }

    if (room.isFriend || String(room.gameKey || "").endsWith("_hundred")) {
      res.status(409).json({ ok: false, code: "UNSUPPORTED_MATCH_MODE", message: "Bu oda reconnect terk işlemini desteklemiyor." });
      return;
    }

    const gameKey = normalizeBaseGameKey(room.gameKey);
    const opponent = getOpponentParticipant(room, participant.playerId);
    let state = null;

    if (!room.resolved && opponent) {
      const isFreePreparationExit = isInitialTwoPlayerPreparation(room, participant);
      if (isFreePreparationExit) {
        markRoomResolved(room, "prestart_cancelled", null, null);
        const states = await refundInitialTwoPlayerPreparationRights(room);
        state = states.get(participant.playerId) || null;
        const opponentSocket = opponent.socketId ? io.sockets.sockets.get(opponent.socketId) : null;
        if (opponentSocket) {
          opponentSocket.emit("opponent_left", { roomId: room.roomId, reason: "prestart_cancelled" });
        }
      } else {
        // Kullanıcı yeniden bağlanma ekranına gelene kadar rakip de oyundan ayrılmışsa
        // kullanıcıya hükmen mağlubiyet yazma. Socket kopması henüz 60 sn timeout ile
        // kesin mağlubiyete dönüşmemiş olsa bile burada iki taraflı terk olarak nötr sonuçlanır.
        const opponentAlreadyAway = opponent.isBot !== true && (
          opponent.connected === false ||
          opponent.awaySince != null ||
          opponent.backgrounded === true
        );
        const protectedByOpponentTerminalLoss =
          reconnectProtectedByOpponentTerminalLoss(room, participant);
        const noPenaltyBecauseOpponentIsGone = reconnectTimeoutShouldBeNoPenalty(room, participant, opponent);

        if (protectedByOpponentTerminalLoss) {
          // Rakip kullanıcı çevrimdışıyken 3 yanlışla/terminal sonuçla kaybetmiş veya bot
          // ayrılmışsa "Hayır" demek kazanılmış maçı beraberliğe çeviremez. Masa puanı verilir.
          await finishRealtimeMatch(room, participant, "reconnect_declined_after_opponent_terminal_loss");
          state = room.awardResult?.winnerState
            || await readAuthoritativePlayerStateReadMostly(participant.playerId, gameKey);
        } else if (noPenaltyBecauseOpponentIsGone) {
          // Yalnız iki gerçek oyuncunun bağlantısı aynı anda geçici olarak kopmuşsa nötr kapat.
          finishRealtimeDraw(
            room,
            opponentAlreadyAway
              ? "reconnect_declined_opponent_already_away"
              : "reconnect_declined_without_penalty"
          );
          state = await readAuthoritativePlayerStateReadMostly(participant.playerId, gameKey);
        } else {
          // Rakip hâlâ aktif ve kullanıcıdan önce terminal olarak kaybetmemişse "Hayır"
          // kullanıcının o anda hükmen mağlubiyeti olarak kesinleştirilir.
          markRoomResolved(room, "reconnect_declined", opponent.playerId, participant.playerId);
          const settled = await awardRealtimeRoom(room, opponent, participant);
          state = settled?.loserState || null;
          const opponentSocket = opponent.socketId ? io.sockets.sockets.get(opponent.socketId) : null;
          if (opponentSocket) {
            opponentSocket.emit("opponent_left", { roomId: room.roomId, reason: "reconnect_declined" });
          }
        }
      }
    } else if (room.prestartRefundPromise) {
      // İlk el başlamadan socket koptuysa refund async devam ediyor olabilir.
      // "Yeniden bağlanma" ekranından gelen HTTP isteği stale hak sayısı dönmesin.
      const states = await room.prestartRefundPromise.catch(() => null);
      state = states?.get(participant.playerId) || null;
    } else if (room.awardPromise) {
      // Disconnect timeout veya rakibin bitirmesi tam bu anda ödülü/cezayı yazıyorsa,
      // stale puan dönmek yerine aynı transaction'ın bitmesini bekle.
      await room.awardPromise.catch(() => null);
    }

    if (!state) {
      state = await readAuthoritativePlayerStateReadMostly(participant.playerId, gameKey);
    }
    const matchWon = room.winnerPlayerId
      ? room.winnerPlayerId === participant.playerId
      : null;
    res.json({ ok: true, gameKey, matchWon, ...state });
  } catch (error) {
    sendLeaderboardError(res, error, "Maç terk sonucu işlenemedi.", "realtime forfeit error:");
  }
});

function markSocketDisconnected(socket) {
  const {
    active,
    room,
    participant,
  } = getRoomContextBySocket(socket);

  if (
    !active ||
    !room ||
    !participant
  ) {
    return;
  }

  activeRooms.delete(socket.id);

  if (
    room.resolved ||
    participant.finishedAt
  ) {
    participant.connected = false;
    participant.socketId = null;
    return;
  }

  const opponent = getOpponentParticipant(room, participant.playerId);

  // İlk eşleşmeden sonra 1. el henüz başlamadıysa bağlantı kopması aktif maç olarak
  // reconnect beklemez: oda hemen iptal edilir ve tüketilmiş oyun hakkı iade edilir.
  // roundIndex > 0 olduğunda ise bu aynı startsAtMillis alanı EL ARASI countdown'dur;
  // o durumda aşağıdaki normal reconnect süreci aynen korunur.
  if (
    isInitialTwoPlayerPreparation(room, participant) &&
    opponent &&
    !opponent.finishedAt
  ) {
    markRoomResolved(room, "prestart_disconnected", null, null);
    participant.connected = false;
    participant.socketId = null;
    participant.awaySince = null;
    participant.backgrounded = false;
    participant.reconnectDeadlineAt = null;

    refundInitialTwoPlayerPreparationRights(room)
      .catch((error) => {
        console.error("prestart disconnect game-right refund error:", error);
      });

    const opponentSocket = opponent.socketId
      ? io.sockets.sockets.get(opponent.socketId)
      : null;
    if (opponentSocket) {
      opponentSocket.emit("opponent_left", {
        roomId: room.roomId,
        reason: "prestart_disconnected",
      });
    }
    return;
  }

  participant.connected = false;
  participant.socketId = null;

  if (!participant.awaySince) {
    participant.awaySince = Date.now();
  }

  scheduleParticipantAwayTimeout(
    room,
    participant.playerId
  );
  scheduleDigitAttackAwayFlow(room, participant.playerId);
}

app.get("/", (req, res) => {
  res.json({
    ok: true,
    service:
      "target-number-matchmaking",
    socket: "socket.io",
    socketPath: SOCKET_PATH,
    database: Boolean(pool),
    leaderboard: Boolean(pool),

    transports: [
      "websocket",
      "polling",
    ],

    waitingQueues: Array.from(
      waitingQueues.entries()
    ).map(([key, queue]) => ({
      key,
      count: queue.length,
    })),

    activeRooms: Array.from(
      realtimeRooms.values()
    ).filter(
      (room) => !room.resolved
    ).length,

    privateRooms: privateRooms.size,
  });
});

app.get("/health", (req, res) => {
  // Render liveness kontrolü PostgreSQL'e sorgu göndermesin.
  res.json({ ok: true, service: "target-number-matchmaking", buildId: SERVER_BUILD_ID,
    gameCount: Object.keys(GAME_DEFINITIONS).length, supportedGames: Object.keys(GAME_DEFINITIONS) });
});

app.get("/ready", async (req, res) => {
  if (!pool) {
    res.status(503).json({ ok: false, database: false });
    return;
  }
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: true });
  } catch (error) {
    console.error("readiness database error:", {
      message: error.message,
      code: error.code,
      detail: error.detail,
    });
    res.status(503).json({ ok: false, database: false, message: "Database bağlantısı başarısız." });
  }
});

app.get(
  "/socket-check",
  (req, res) => {
    res.json({
      ok: true,
      socketPath: SOCKET_PATH,
      androidUrlMustBe:
        "https://renderdepo-tpqh.onrender.com",
      androidUrlMustNotInclude:
        "/socket.io",
      transports: [
        "websocket",
        "polling",
      ],
    });
  }
);

io.engine.on(
  "connection_error",
  (err) => {
    realtimeLog(
      "Engine.IO connection_error:",
      {
        code: err.code,
        message: err.message,
        context: err.context,
        url:
          err.req &&
          err.req.url,
        userAgent:
          err.req &&
          err.req.headers &&
          err.req.headers[
            "user-agent"
          ],
        origin:
          err.req &&
          err.req.headers &&
          err.req.headers.origin,
      }
    );
  }
);

io.engine.on(
  "connection",
  (rawSocket) => {
    realtimeLog(
      "Engine.IO connected:",
      rawSocket.id,
      "transport:",
      rawSocket.transport.name
    );
  }
);


function authenticatedSocketPlayer(socket, payload, errorEvent = "match_error") {
  const session = verifySessionToken(payload?.authToken);
  if (!session) {
    socket.emit(errorEvent, {
      code: "AUTH_REQUIRED",
      message: "Oyuncu oturumu doğrulanamadı. Ana ekrana dönüp tekrar deneyin.",
    });
    return null;
  }

  // Yeniden bağlanmada da istemcinin gönderdiği ad/ülke/kimlik kullanılmaz.
  // Odaya erişim yalnızca imzalı oturumdaki değiştirilemez oyuncu kimliğiyle yapılır.
  return {
    id: safePlayerId(session.sub, session.sub),
    name: "",
    country: "",
  };
}

async function authenticatedSocketPlayerFromDatabase(socket, payload, errorEvent = "match_error") {
  const session = verifySessionToken(payload?.authToken);
  if (!session) {
    socket.emit(errorEvent, { code: "AUTH_REQUIRED", message: "Oyuncu oturumu doğrulanamadı. Ana ekrana dönüp tekrar deneyin." });
    return null;
  }
  const gameSessionId = normalizeGameplaySessionId(payload?.gameSessionId);
  if (!gameSessionId) {
    socket.emit(errorEvent, { code: "GAME_SESSION_REQUIRED", message: "Bu cihaz için aktif oyun oturumu bulunamadı." });
    return null;
  }
  if (!pool) {
    socket.emit(errorEvent, { code: "DATABASE_REQUIRED", message: "Sunucu veritabanı hazır değil." });
    return null;
  }
  const gameKey = normalizeBaseGameKey(payload?.gameKey);
  const client = await pool.connect();
  try {
    await ensurePlayerGameProgress(client, session.sub, gameKey);
    const result = await client.query(
      `SELECT p.username, p.country,
              gp.tournament_stage, gp.tournament_rights,
              gp.tournament_completed, gp.tournament_entry_active,
              gp.general_score,
              gp.two_player_finish_count, gp.two_player_finish_total_ms,
              gp.two_player_score_count, gp.two_player_score_total, gp.bot_timing_game_count
       FROM players p
       JOIN player_progress g ON g.player_id = p.player_id
       JOIN player_game_progress gp ON gp.player_id = p.player_id AND gp.game_key = $3
       JOIN player_game_sessions gs
         ON gs.player_id = p.player_id
        AND gs.session_id = $2
        AND gs.expires_at > NOW()
       WHERE p.player_id = $1`,
      [session.sub, gameSessionId, gameKey]
    );
    if (result.rowCount === 0) {
      socket.emit(errorEvent, { code: "GAME_SESSION_REPLACED", message: "Bu oyun oturumu daha yeni bir oturum tarafından geçersiz kılındı." });
      return null;
    }
    socket.data.playerId = safePlayerId(session.sub, session.sub);
    socket.data.gameSessionId = gameSessionId;
    const row = result.rows[0] || {};
    return {
      gameKey,
      player: safePlayer({ id: session.sub, name: row.username, country: row.country }, session.sub),
      tournamentStage: Math.max(1, Math.min(Number(row.tournament_stage || 1), 8)),
      tournamentRights: Math.max(0, Math.min(Number(row.tournament_rights ?? 3), 3)),
      tournamentCompleted: row.tournament_completed === true,
      tournamentEntryActive: row.tournament_entry_active === true,
      generalScore: Math.max(0, Number(row.general_score || 0)),
      twoPlayerFinishProfile: normalizeTwoPlayerFinishProfile({
        finishCount: row.two_player_finish_count,
        finishTotalMs: row.two_player_finish_total_ms,
        scoreCount: row.two_player_score_count,
        scoreTotal: row.two_player_score_total,
        botGameCount: row.bot_timing_game_count,
        generalScore: row.general_score,
      }),
    };
  } catch (error) {
    console.error("socket player load error:", error);
    socket.emit(errorEvent, { code: "PLAYER_STATE_ERROR", message: "Oyuncu bilgisi sunucudan alınamadı." });
    return null;
  } finally {
    client.release();
  }
}

app.get("/game/two-player/rooms", requireAuth, async (req, res) => {
  if (!requireDatabase(res)) return;
  expireOldOpenTables();
  expireGeneratedLobbyBots();
  const difficulty = secureDifficulty(req.query.difficulty);
  const gameKey = normalizeBaseGameKey(req.query.gameKey);
  try {
    const scoreResult = await pool.query(
      `SELECT general_score
       FROM player_game_progress
       WHERE player_id = $1 AND game_key = $2`,
      [req.auth.sub, gameKey]
    );
    const requesterScore = Math.max(0, Number(scoreResult.rows[0]?.general_score || 0));
    const realTables = [...publicOpenTables.values()]
      .filter((table) =>
        table.player.id !== req.auth.sub &&
        table.difficulty === difficulty &&
        normalizeBaseGameKey(table.gameKey) === gameKey
      )
      .sort((a, b) => a.createdAt - b.createdAt);

    const usedListings = new Set();
    const groups = TWO_PLAYER_ROOM_GROUPS.map((group, groupIndex) => {
      const countRange = LOBBY_ROOM_COUNT_RANGES[groupIndex] || { min: 10, max: 20 };
      const normalTargetCount = roomTargetCount(groupIndex, gameKey, difficulty);
      const realCandidates = realTables.filter((table) => {
        if (usedListings.has(table.listingId)) return false;
        return table.stakePoints >= group.minScore &&
          (group.maxScore == null || table.stakePoints <= group.maxScore);
      });

      // Gerçek oyuncular bot hedefinden önceliklidir. Salondaki gerçek masa sayısı temel hedefi
      // aşıyorsa, o salonun kullanıcı tarafından istenen üst görünür sayısına kadar hepsi gösterilir.
      const targetCount = Math.min(
        countRange.max,
        Math.max(normalTargetCount, realCandidates.length)
      );
      const matchingReal = realCandidates.slice(0, countRange.max);
      matchingReal.forEach((table) => usedListings.add(table.listingId));
      const rooms = matchingReal.map((table) => ({
        listingId: table.listingId,
        opponentName: table.player.name,
        opponentCountry: table.player.country,
        stakePoints: table.stakePoints,
        roundCount: normalizeRoundCount(table.roundCount),
        isBot: false,
      }));

      // Hazır botlar kalıcı kullanıcı geçmişi tutmaz. Aynı oyun+zorluk+lig için tüm
      // kullanıcılar aynı aktif bot slotlarını görür. Bir botla sadece eşleşilmesi onu
      // listeden kaldırmaz; ilk el gerçekten başladığında slot yeni botla değiştirilir.
      const desiredBotCount = Math.max(0, targetCount - rooms.length);
      const activeBotIndexes = ensureSharedLobbyBotPool(gameKey, difficulty, group.id, desiredBotCount);
      for (const botIndex of activeBotIndexes) {
        if (rooms.length >= targetCount) break;
        const identity = sharedLobbyBotIdentity(group.id, botIndex);
        const stakePoints = deterministicLobbyStakeForGroup(group, difficulty, botIndex);
        const currentMultiRoomCount = rooms.filter((room) => normalizeRoundCount(room.roundCount) > 1).length;
        const roundCount = generatedRoomRoundCount(groupIndex, currentMultiRoomCount, targetCount, botIndex);
        const listingId = sharedLobbyBotListingId(gameKey, difficulty, group.id, botIndex);
        generatedLobbyBots.set(listingId, {
          listingId,
          botIndex,
          groupId: group.id,
          player: {
            id: `bot_shared_${group.id}_${botIndex}`,
            name: identity.name,
            country: identity.country,
            isBot: true,
          },
          gameKey,
          difficulty,
          stakePoints,
          roundCount,
          createdAt: Date.now(),
          stateless: true,
        });
        rooms.push({
          listingId,
          opponentName: identity.name,
          opponentCountry: identity.country,
          stakePoints,
          roundCount,
          isBot: true,
        });
      }

      return {
        ...group,
        targetCount,
        eligible: requesterScore >= group.minScore && (
          group.id === "sonsuz" || requesterScore <= Number(group.maxScore ?? TWO_PLAYER_MAX_TABLE_STAKE)
        ),
        rooms,
      };
    });
    res.json({ ok: true, score: requesterScore, gameKey, difficulty, groups });
  } catch (error) {
    sendLeaderboardError(res, error, "Oda listesi alınamadı.", "room lobby error:");
  }
});

io.on("connection", (socket) => {
  realtimeLog(
    "Socket connected:",
    socket.id,
    "transport:",
    socket.conn.transport.name
  );

  const socketClientIp = forwardedClientIp(socket.request);
  const sensitiveSocketEvents = new Set([
    "create_open_table",
    "start_open_table_bot",
    "join_match",
    "resume_match",
    "create_friend_room",
    "join_friend_room",
    "player_finished",
  ]);

  socket.use((packet, next) => {
    const eventName = String(packet?.[0] || "unknown").slice(0, 80);
    const identity = socket.data?.playerId || socketClientIp;

    const incomingGameKey = packet?.[1]?.gameKey;
    if (incomingGameKey !== undefined && incomingGameKey !== null && String(incomingGameKey).trim() !== "") {
      try {
        normalizeBaseGameKey(incomingGameKey);
      } catch (error) {
        socket.emit("match_error", {
          code: error.publicCode || "UNSUPPORTED_GAME",
          message: error.message || "Desteklenmeyen oyun.",
        });
        return;
      }
    }

    const generalLimit = consumeSecurityRateLimit(
      "socket-packet",
      identity,
      Math.max(60, Math.min(2_000, Number(process.env.SOCKET_PACKET_RATE_LIMIT_10S || 300) || 300)),
      10_000
    );
    if (!generalLimit.allowed) {
      socket.emit("match_error", {
        code: "RATE_LIMITED",
        message: "Çok fazla gerçek zamanlı istek gönderildi. Kısa süre sonra tekrar deneyin.",
      });
      return;
    }

    if (sensitiveSocketEvents.has(eventName)) {
      const sensitiveLimit = consumeSecurityRateLimit(
        `socket-sensitive:${eventName}`,
        identity,
        Math.max(10, Math.min(300, Number(process.env.SOCKET_SENSITIVE_RATE_LIMIT_10S || 60) || 60)),
        10_000
      );
      if (!sensitiveLimit.allowed) {
        socket.emit("match_error", {
          code: "RATE_LIMITED",
          message: "Bu işlem çok sık tekrarlandı. Kısa süre sonra tekrar deneyin.",
        });
        return;
      }
    }

    next();
  });

  socket.on("client_capabilities", (payload = {}) => {
    if (payload.scopedLobbyEvents === true) {
      socket.data.supportsScopedLobbyEvents = true;
    }
  });

  socket.on("lobby_subscribe", (payload = {}) => {
    socket.data.supportsScopedLobbyEvents = true;
    const difficulty = secureDifficulty(payload.difficulty);
    const gameKey = normalizeBaseGameKey(payload.gameKey);
    const targetRoom = lobbySocketRoom(difficulty, gameKey);
    for (const roomName of socket.rooms) {
      if (roomName.startsWith("lobby:") && roomName !== targetRoom) socket.leave(roomName);
    }
    socket.join(targetRoom);
  });

  socket.on("lobby_unsubscribe", (payload = {}) => {
    const difficulty = secureDifficulty(payload.difficulty);
    socket.leave(lobbySocketRoom(difficulty, normalizeBaseGameKey(payload.gameKey)));
  });

  socket.conn.on(
    "upgrade",
    (transport) => {
      realtimeLog(
        "Socket upgraded:",
        socket.id,
        "transport:",
        transport.name
      );
    }
  );

  socket.on(
    "create_open_table",
    async (payload = {}) => {
      expireOldOpenTables();
      const identity = await authenticatedSocketPlayerFromDatabase(socket, payload, "match_error");
      if (!identity) return;
      const gameKey = normalizeBaseGameKey(payload.gameKey);
      const difficulty = secureDifficulty(payload.difficulty);
      let stakePoints;
      let roundCount;
      try {
        assertOpenTableStake(payload.stakePoints, identity.generalScore, difficulty);
        stakePoints = normalizeRequestedStake(payload.stakePoints, difficulty, identity.generalScore, false);
        roundCount = assertRoundCountEligibility(payload.roundCount, identity.generalScore, stakePoints);
      } catch (error) {
        socket.emit("match_error", { code: error.publicCode || "INVALID_WAGER", message: error.message });
        return;
      }

      removeFromAllQueues(socket.id, identity.player.id);
      removeOpenTablesForSocket(socket.id);
      leaveRoomAsCancel(socket);

      const listingId = `real:${crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(12).toString("hex")}`;
      const tablePuzzles = Array.from({ length: roundCount }, () => generateTwoPlayerPuzzleForGame(gameKey, difficulty));
      publicOpenTables.set(listingId, {
        listingId,
        ownerSocketId: socket.id,
        player: identity.player,
        generalScore: identity.generalScore,
        gameKey,
        difficulty,
        stakePoints,
        roundCount,
        puzzles: tablePuzzles,
        puzzle: tablePuzzles[0],
        createdAt: Date.now(),
      });
      emitRoomLobbyChanged(difficulty, gameKey);
      socket.emit("open_table_created", { listingId, gameKey, stakePoints, difficulty, roundCount });
      socket.emit("waiting", { gameKey, difficulty, matchMode: "open_table", stakePoints, roundCount });
    }
  );

  socket.on(
    "start_open_table_bot",
    async (payload = {}) => {
      expireOldOpenTables();
      const identity = await authenticatedSocketPlayerFromDatabase(socket, payload, "match_error");
      if (!identity) return;

      const listingId = safeText(payload.listingId, "", 128);
      const table = publicOpenTables.get(listingId);
      if (
        !table ||
        table.ownerSocketId !== socket.id ||
        table.player.id !== identity.player.id
      ) {
        socket.emit("match_error", {
          code: "ROOM_NOT_FOUND",
          message: "Açık masa artık uygun değil.",
        });
        return;
      }

      const tableGroup = roomGroupForStake(table.stakePoints);
      // Masa Aç botu hazır salon havuzundan ayrı, yalnız bu maç için RAM'de üretilir.
      // PostgreSQL bot geçmişi tutulmaz.
      const sharedBot = nextEphemeralLobbyBot(tableGroup.id);

      try {
        assertRoundCountEligibility(table.roundCount, identity.generalScore, table.stakePoints);
        await consumeGameRightsForPlayers(
          [identity.player.id],
          table.difficulty,
          table.stakePoints,
          table.gameKey,
          true
        );
      } catch (error) {
        socket.emit("match_error", {
          code: error.publicCode || "NO_GAME_RIGHT",
          message: error.message || "Oyun başlatılamadı.",
        });
        return;
      }

      publicOpenTables.delete(listingId);
      emitRoomLobbyChanged(table.difficulty, table.gameKey);
      await clearBotFallbackEligibilityForPlayers([identity.player.id]);

      const botPlayer = {
        id: `bot_shared_${tableGroup.id}_${sharedBot.botIndex}`,
        name: sharedBot.identity.name,
        country: sharedBot.identity.country,
        isBot: true,
      };

      const room = createRealtimeRoom(
        socket,
        identity.player,
        null,
        botPlayer,
        table.gameKey,
        table.difficulty,
        table.puzzle,
        null,
        null,
        table.stakePoints,
        "open_table",
        TWO_PLAYER_PREPARE_MS,
        table.roundCount,
        table.puzzles,
        identity.twoPlayerFinishProfile
      );
      if (isFirstFinishRaceGameKey(table.gameKey) || ["balance_bar", "digit_shift", "degree_links", "remainder_hunt", "elevator_route", "operation_order", "slitherlink", "kenken", "binairo", "battery_fill", "kakuro", "masyu", "hidato_arrow", "factor_blocks", "slant", "animal_value", "operation_match", "sets", "number_route", "coordinate_route", "water_balance", "speed_race", "shape_logic", "number_machine", "zero_balance", "peak_route", "total_profit", "password_hunt", "prime_balloons", "train_load", "gear_balance", "pipe_flow", "circuit_resistance", "rectangle_fit", "team_ranking", "knot_solver", "mine_field", "star_constellation", "clock_math", "solution_bottles", "compass_turn", "zero_rows", "barter_chain", "fuel_route", "symmetry_sum", "gem_regions","nearest_square","strip_slide","target_range","cross_sum"].includes(normalizeBaseGameKey(table.gameKey))) {
        try {
          await incrementAdaptiveBotTimingGame(identity.player.id, table.gameKey);
        } catch (error) {
          console.error("first-finish bot game counter update failed:", error);
        }
      }

      socket.emit("match_found", {
        roomId: room.roomId,
        opponent: {
          name: botPlayer.name,
          country: botPlayer.country,
          matchKey: matchmakingPlayerKey(botPlayer.id),
        },
        puzzle: room.puzzle,
        stakePoints: room.stakePoints,
        matchMode: "open_table",
        startsAtMillis: room.startsAtMillis,
        roundCount: room.roundCount,
        roundIndex: room.roundIndex,
        isBot: true,
      });
    }
  );

  socket.on(
    "join_match",
    async (payload = {}) => {
      const gameKey = normalizeMatchGameKey(payload.gameKey);
      let difficulty = String(payload.difficulty || "Medium");
      const identity = await authenticatedSocketPlayerFromDatabase(socket, payload, "match_error");
      if (!identity) return;
      const player = identity.player;
      const tournamentStage = gameKey.endsWith("_tournament") ? identity.tournamentStage : null;
      const matchMode = gameKey.endsWith("_tournament")
        ? "tournament"
        : safeText(payload.matchMode, "quick", 32);
      const listingId = safeText(payload.listingId, "", 128);
      const excludedOpponentMatchKey = safeText(payload.excludedOpponentMatchKey, "", 64);

      if (gameKey.endsWith("_tournament")) {
        if (
          identity.tournamentEntryActive !== true ||
          identity.tournamentCompleted === true ||
          identity.tournamentRights <= 0
        ) {
          socket.emit("match_error", {
            code: "TOURNAMENT_ENTRY_REQUIRED",
            message: `Turnuvaya katılmak için ${TOURNAMENT_ENTRY_TICKET_COST} biletle aktif giriş yapılmalıdır.`,
          });
          return;
        }
        difficulty = "Standard";
      } else {
        // Oyuncunun toplam oyun puanına üst sınır yoktur. 10 milyon tavanı yalnız
        // bu eşleşmede oluşacak masa puanı için uygulanır.
        difficulty = secureDifficulty(difficulty);
      }

      removeFromAllQueues(socket.id, player.id);
      removePrivateRoomsForSocket(socket.id, false);
      removeOpenTablesForSocket(socket.id);
      leaveRoomAsCancel(socket);

      if (!gameKey.endsWith("_tournament") && listingId.startsWith("bot:")) {
        expireGeneratedLobbyBots();
        let botTable = generatedLobbyBots.get(listingId);
        if (botTable && normalizeBaseGameKey(botTable.gameKey) !== normalizeBaseGameKey(gameKey)) botTable = null;

        if (!botTable) {
          const parsed = parseSharedLobbyBotListingId(listingId);
          if (
            !parsed ||
            parsed.gameKey !== normalizeBaseGameKey(gameKey) ||
            parsed.difficulty !== secureDifficulty(difficulty)
          ) {
            socket.emit("match_error", { code: "ROOM_NOT_FOUND", message: "Seçilen bot masası artık uygun değil." });
            return;
          }
          botTable = buildSharedLobbyBotTable(
            gameKey,
            difficulty,
            parsed.groupId,
            parsed.botIndex,
            listingId
          );
          if (!botTable) {
            socket.emit("match_error", { code: "ROOM_NOT_FOUND", message: "Seçilen bot masası artık uygun değil." });
            return;
          }
        }

        if (!isSharedLobbyBotActive(gameKey, difficulty, botTable.groupId, botTable.botIndex)) {
          socket.emit("match_error", {
            code: "ROOM_NOT_FOUND",
            message: "Seçilen bot masası yenilendi. Salon listesi güncellenecek.",
          });
          return;
        }
        if (identity.generalScore < botTable.stakePoints) {
          socket.emit("match_error", { code: "INSUFFICIENT_SCORE", message: "Bu masaya katılmak için yeterli puanınız yok." });
          return;
        }
        try {
          assertRoundCountEligibility(botTable.roundCount, identity.generalScore, botTable.stakePoints);
          await consumeGameRightsForPlayers([player.id], botTable.difficulty, botTable.stakePoints, gameKey, true);
        } catch (error) {
          socket.emit("match_error", { code: error.publicCode || "NO_GAME_RIGHT", message: error.message || "Oyun başlatılamadı." });
          return;
        }
        if (!botTable.stateless) generatedLobbyBots.delete(listingId);
        const botPuzzles = Array.from({ length: botTable.roundCount }, () => generateTwoPlayerPuzzleForGame(gameKey, botTable.difficulty));
        const room = createRealtimeRoom(
          socket, player, null, botTable.player, normalizeBaseGameKey(gameKey), botTable.difficulty,
          botPuzzles[0], null, null, botTable.stakePoints, "ready_room", TWO_PLAYER_PREPARE_MS,
          botTable.roundCount, botPuzzles, identity.twoPlayerFinishProfile
        );
        // Sadece eşleşme botu tüketmez. İlk el gerçekten başladığında match_play_started
        // bu slotu yeni bir ortak botla değiştirecek.
        room.lobbyBotReservation = {
          gameKey: normalizeBaseGameKey(gameKey),
          difficulty: botTable.difficulty,
          groupId: botTable.groupId,
          botIndex: botTable.botIndex,
          listingId: botTable.listingId,
        };
        room.lobbyBotReservationConsumed = false;
        if (isFirstFinishRaceGameKey(gameKey) || ["balance_bar", "digit_shift", "degree_links", "remainder_hunt", "elevator_route", "operation_order", "slitherlink", "kenken", "binairo", "battery_fill", "kakuro", "masyu", "hidato_arrow", "factor_blocks", "slant", "animal_value", "operation_match", "sets", "number_route", "coordinate_route", "water_balance", "speed_race", "shape_logic", "number_machine", "zero_balance", "peak_route", "total_profit", "password_hunt", "prime_balloons", "train_load", "gear_balance", "pipe_flow", "circuit_resistance", "rectangle_fit", "team_ranking", "knot_solver", "mine_field", "star_constellation", "clock_math", "solution_bottles", "compass_turn", "zero_rows", "barter_chain", "fuel_route", "symmetry_sum", "gem_regions","nearest_square","strip_slide","target_range","cross_sum"].includes(normalizeBaseGameKey(gameKey))) {
          try {
            await incrementAdaptiveBotTimingGame(player.id, gameKey);
          } catch (error) {
            console.error("first-finish bot game counter update failed:", error);
          }
        }
        socket.emit("match_found", {
          roomId: room.roomId,
          opponent: { name: botTable.player.name, country: botTable.player.country, matchKey: matchmakingPlayerKey(botTable.player.id) },
          puzzle: room.puzzle,
          stakePoints: room.stakePoints,
          matchMode: "ready_room",
          startsAtMillis: room.startsAtMillis,
          roundCount: room.roundCount,
          roundIndex: room.roundIndex,
          isBot: true,
        });
        return;
      }

      if (!gameKey.endsWith("_tournament") && listingId.startsWith("real:")) {
        expireOldOpenTables();
        const table = publicOpenTables.get(listingId);
        const ownerSocket = table ? io.sockets.sockets.get(table.ownerSocketId) : null;
        if (!table || !ownerSocket || table.player.id === player.id || normalizeBaseGameKey(table.gameKey) !== normalizeBaseGameKey(gameKey)) {
          socket.emit("match_error", { code: "ROOM_NOT_FOUND", message: "Seçilen masa artık uygun değil." });
          return;
        }
        if (identity.generalScore < table.stakePoints) {
          socket.emit("match_error", { code: "INSUFFICIENT_SCORE", message: "Bu masaya katılmak için yeterli puanınız yok." });
          return;
        }
        try {
          assertRoundCountEligibility(table.roundCount, identity.generalScore, table.stakePoints);
          await consumeGameRightsForPlayers([player.id, table.player.id], table.difficulty, table.stakePoints, gameKey, true);
        } catch (error) {
          const message = error.message || "İki oyunculu oyun hakkı doğrulanamadı.";
          socket.emit("match_error", { code: error.publicCode || "NO_GAME_RIGHT", message });
          ownerSocket.emit("match_error", { code: error.publicCode || "NO_GAME_RIGHT", message });
          publicOpenTables.delete(listingId);
          emitRoomLobbyChanged(table.difficulty, table.gameKey);
          return;
        }
        publicOpenTables.delete(listingId);
        emitRoomLobbyChanged(table.difficulty, table.gameKey);
        await clearBotFallbackEligibilityForPlayers([player.id, table.player.id]);
        const room = createRealtimeRoom(
          socket, player, ownerSocket, table.player, table.gameKey, table.difficulty,
          table.puzzle, null, null, table.stakePoints, "ready_room", TWO_PLAYER_PREPARE_MS,
          table.roundCount, table.puzzles
        );
        socket.emit("match_found", {
          roomId: room.roomId, opponent: { name: table.player.name, country: table.player.country, matchKey: matchmakingPlayerKey(table.player.id) },
          puzzle: room.puzzle, stakePoints: table.stakePoints, matchMode: "ready_room",
          startsAtMillis: room.startsAtMillis, roundCount: room.roundCount, roundIndex: room.roundIndex, isBot: false
        });
        ownerSocket.emit("match_found", {
          roomId: room.roomId, opponent: { name: player.name, country: player.country, matchKey: matchmakingPlayerKey(player.id) },
          puzzle: room.puzzle, stakePoints: table.stakePoints, matchMode: "open_table",
          startsAtMillis: room.startsAtMillis, roundCount: room.roundCount, roundIndex: room.roundIndex, isBot: false
        });
        return;
      }

      const puzzle = gameKey.endsWith("_tournament")
        ? generatePuzzleForGame(gameKey, difficulty)
        : generateTwoPlayerPuzzleForGame(gameKey, difficulty);
      let requestedStake = 0;
      if (!gameKey.endsWith("_tournament")) {
        try {
          requestedStake = normalizeRequestedStake(
            payload.stakePoints, difficulty, identity.generalScore, matchMode === "quick"
          );
        } catch (error) {
          socket.emit("match_error", { code: error.publicCode || "INVALID_WAGER", message: error.message });
          return;
        }
      }

      const key = queueKey(gameKey, difficulty);
      const queue = waitingQueues.get(key) || [];
      const quickRange = !gameKey.endsWith("_tournament") && matchMode === "quick"
        ? quickStakeRange(identity.generalScore, difficulty)
        : null;
      const skippedOpponents = [];
      while (queue.length > 0) {
        const opponent = queue.shift();
        const opponentSocket = io.sockets.sockets.get(opponent.socketId);
        if (!opponentSocket || opponentSocket.id === socket.id) continue;
        if (opponent.player?.id && opponent.player.id === player.id) continue;
        if (
          excludedOpponentMatchKey &&
          matchmakingPlayerKey(opponent.player?.id) === excludedOpponentMatchKey
        ) {
          skippedOpponents.push(opponent);
          continue;
        }
        if (
          opponent.excludedOpponentMatchKey &&
          matchmakingPlayerKey(player.id) === opponent.excludedOpponentMatchKey
        ) {
          skippedOpponents.push(opponent);
          continue;
        }

        let selectedStake = 0;
        if (!gameKey.endsWith("_tournament")) {
          if (matchMode === "quick" && opponent.matchMode === "quick" && quickRange) {
            const overlapMin = Math.max(quickRange.minStake, Number(opponent.quickMinStake || 0));
            const overlapMax = Math.min(quickRange.maxStake, Number(opponent.quickMaxStake || 0));
            if (overlapMin > overlapMax) {
              skippedOpponents.push(opponent);
              continue;
            }
            selectedStake = Math.min(
              TWO_PLAYER_MAX_TABLE_STAKE,
              overlapMax <= overlapMin
                ? overlapMin
                : secureRandomInt(overlapMin, overlapMax + 1)
            );
          } else {
            selectedStake = Math.min(
              TWO_PLAYER_MAX_TABLE_STAKE,
              Math.max(
                minimumTwoPlayerStake(difficulty),
                Math.min(requestedStake, opponent.stakePoints, identity.generalScore, opponent.generalScore)
              )
            );
          }
        }
        waitingQueues.set(key, [...skippedOpponents, ...queue]);
        const selectedPuzzle = opponent.puzzle || puzzle;
        if (!gameKey.endsWith("_tournament")) {
          try {
            await consumeGameRightsForPlayers([player.id, opponent.player.id], difficulty, selectedStake, gameKey, true);
          } catch (error) {
            const message = error.message || "İki oyunculu oyun hakkı doğrulanamadı.";
            socket.emit("match_error", { code: error.publicCode || "NO_GAME_RIGHT", message });
            opponentSocket.emit("match_error", { code: error.publicCode || "NO_GAME_RIGHT", message });
            return;
          }
        }
        await clearBotFallbackEligibilityForPlayers([player.id, opponent.player.id]);
        const room = createRealtimeRoom(
          socket, player, opponentSocket, opponent.player, gameKey, difficulty, selectedPuzzle,
          tournamentStage, opponent.tournamentStage, selectedStake, matchMode,
          gameKey.endsWith("_tournament") ? TOURNAMENT_PREPARE_MS : TWO_PLAYER_PREPARE_MS
        );
        socket.emit("match_found", {
          roomId: room.roomId, opponent: { name: opponent.player.name, country: opponent.player.country, matchKey: matchmakingPlayerKey(opponent.player.id) },
          puzzle: room.puzzle, stakePoints: selectedStake, matchMode,
          startsAtMillis: room.startsAtMillis, roundCount: room.roundCount, roundIndex: room.roundIndex, isBot: false
        });
        opponentSocket.emit("match_found", {
          roomId: room.roomId, opponent: { name: player.name, country: player.country, matchKey: matchmakingPlayerKey(player.id) },
          puzzle: room.puzzle, stakePoints: selectedStake, matchMode: opponent.matchMode || matchMode,
          startsAtMillis: room.startsAtMillis, roundCount: room.roundCount, roundIndex: room.roundIndex, isBot: false
        });
        realtimeLog("Match found:", room.roomId, key, "stake:", selectedStake);
        return;
      }

      queue.unshift(...skippedOpponents);
      queue.push({
        socketId: socket.id, player, puzzle, tournamentStage, joinedAt: Date.now(),
        stakePoints: requestedStake, generalScore: identity.generalScore, matchMode,
        quickMinStake: quickRange?.minStake || requestedStake,
        quickMaxStake: quickRange?.maxStake || requestedStake,
        excludedOpponentMatchKey,
      });
      waitingQueues.set(key, queue);
      await markBotFallbackEligibility(player.id, gameKey, difficulty);
      socket.emit("waiting", { gameKey, difficulty, matchMode, stakePoints: requestedStake });
    }
  );

  socket.on(
    "resume_match",
    async (payload = {}) => {
      const roomId = String(
        payload.roomId || ""
      ).trim();

      const player = authenticatedSocketPlayer(socket, payload, "resume_error");
      if (!player) return;

      const resumeGameSessionId = normalizeGameplaySessionId(payload?.gameSessionId);
      if (resumeGameSessionId) {
        socket.data.playerId = player.id;
        socket.data.gameSessionId = resumeGameSessionId;
        if (!(await socketHasActiveGameplaySession(socket, player.id, "resume_error"))) return;
      }

      const room =
        realtimeRooms.get(roomId);

      if (!roomId || !room) {
        socket.emit(
          "resume_error",
          {
            code: "ROOM_NOT_FOUND",
            message:
              "Yeniden bağlanılacak aktif oda bulunamadı.",
          }
        );

        return;
      }

      const participant =
        getParticipant(
          room,
          player.id
        );

      const opponent =
        getOpponentParticipant(
          room,
          player.id
        );

      if (!participant) {
        socket.emit(
          "resume_error",
          {
            code:
              "PLAYER_NOT_FOUND",
            message:
              "Bu oyuncu için yeniden bağlanma bilgisi bulunamadı.",
          }
        );

        return;
      }

      if (room.resolved) {
        socket.emit(
          "resume_error",
          {
            code:
              "MATCH_RESOLVED",
            message:
              "Bu maç zaten sona ermiş.",
            opponentFinishedMs:
              Number(
                opponent?.elapsedMs ||
                  0
              ),
            won: room.winnerPlayerId
              ? room.winnerPlayerId === participant.playerId
              : null,
          }
        );

        return;
      }

      if (
        participant.awaySince &&
        Date.now() >
          participant.awaySince +
            ROOM_RECONNECT_TIMEOUT_MS
      ) {
        resolveRoomByAwayTimeout(
          room.roomId,
          participant.playerId
        );

        socket.emit(
          "resume_error",
          {
            code:
              "RECONNECT_EXPIRED",
            message:
              "1 dakikalık yeniden bağlanma süresi doldu.",
            opponentFinishedMs:
              Number(
                opponent?.elapsedMs ||
                  0
              ),
            won: room.winnerPlayerId
              ? room.winnerPlayerId === participant.playerId
              : null,
          }
        );

        return;
      }

      if (
        participant.socketId &&
        participant.socketId !==
          socket.id
      ) {
        activeRooms.delete(
          participant.socketId
        );
      }

      attachSocketToRoom(
        socket,
        room,
        participant.playerId
      );

      clearParticipantAwayState(
        room,
        participant.playerId
      );

      socket.emit(
        "resume_state",
        {
          roomId: room.roomId,

          opponent: {
            name:
              opponent?.name ||
              "Rakip",
            country:
              opponent?.country ||
              "",
            matchKey: opponent?.playerId
              ? matchmakingPlayerKey(opponent.playerId)
              : "",
          },

          puzzle: room.puzzle,
          stakePoints: room.stakePoints || 0,
          matchMode: room.matchMode || "quick",
          startsAtMillis: room.startsAtMillis || room.createdAt,
          roundCount: room.roundCount || 1,
          roundIndex: room.roundIndex || 0,
          isBot: opponent?.isBot === true,
          myRoundWins: Number(participant.roundWins || 0),
          opponentRoundWins: Number(opponent?.roundWins || 0),

          opponentFinishedMs: Number(opponent?.roundElapsedMs || 0),

          // Generic games only need the latest board to continue after a reconnect.
          // This object is replaced on every checkpoint update; no move history is retained.
          resumeCheckpoint:
            participant.resumeCheckpoint &&
            participant.resumeCheckpoint.roundIndex === room.roundIndex &&
            participant.resumeCheckpoint.gameKey === normalizeBaseGameKey(room.gameKey)
              ? participant.resumeCheckpoint
              : null,
        }
      );

      realtimeLog(
        "Match resumed:",
        room.roomId,
        participant.playerId,
        socket.id
      );
    }
  );

  socket.on(
    "match_play_started",
    async (payload = {}) => {
      const fallbackActive = activeRooms.get(socket.id);
      const roomId = String(payload.roomId || fallbackActive?.roomId || "").trim();
      const room = realtimeRooms.get(roomId);
      const playerId = fallbackActive?.playerId || roomParticipants(room).find(
        (item) => item.socketId === socket.id
      )?.playerId;
      const participant = getParticipant(room, playerId);

      if (!room || !participant || room.resolved || participant.isBot) return;
      if (!(await socketHasActiveGameplaySession(socket, participant.playerId, "match_error"))) return;

      // Arka plana geçmiş/kapanmakta olan istemciden geç ulaşan başlangıç eventi ceza
      // kapısını açamaz. Yeni Android istemcisi bu eventi yalnız RESUMED oyun ekranından yollar;
      // bu sunucu kontrolü de event sıralaması ters dönerse ek güvenlik sağlar.
      if (participant.backgrounded === true || participant.connected !== true) return;

      const requestedRoundIndex = Math.max(0, Number(payload.roundIndex || 0));
      if (requestedRoundIndex !== Number(room.roundIndex || 0)) return;
      if (Date.now() + 500 < Number(room.startsAtMillis || 0)) return;

      // Hazır masadaki bot yalnız eşleşildi diye kaybolmaz. İlk el gerçekten oyun
      // ekranında başladığı anda ortak salon slotu başka bir botla değiştirilir.
      if (room.roundIndex === 0) {
        consumeReadyRoomLobbyBotAfterPlayStarted(room);
      }

      // İlk el için puan cezası, geri sayım saatinin dolmasına değil kullanıcının gerçekten
      // oyun ekranına geçtiğine bağlanır. Socket/cancel olayı birkaç yüz ms geç ulaşsa bile
      // hazırlık aşamasında kapanan uygulama artık hükmen mağlubiyet sayılmaz.
      if (room.roundIndex === 0) {
        participant.firstRoundPlayStarted = true;
      }
    }
  );

  socket.on(
    "player_backgrounded",
    (payload = {}) => {
      const fallbackActive =
        activeRooms.get(socket.id);

      const roomId = String(
        payload.roomId ||
          fallbackActive?.roomId ||
          ""
      ).trim();

      const room =
        realtimeRooms.get(roomId);

      const playerId =
        fallbackActive?.playerId ||
        roomParticipants(room).find(
          (item) =>
            item.socketId ===
            socket.id
        )?.playerId;

      const participant =
        getParticipant(
          room,
          playerId
        );

      if (
        !room ||
        !participant ||
        room.resolved ||
        participant.finishedAt
      ) {
        return;
      }

      if (!participant.awaySince) {
        participant.awaySince =
          Date.now();
      }

      participant.backgrounded = true;

      scheduleParticipantAwayTimeout(
        room,
        participant.playerId
      );
      scheduleDigitAttackAwayFlow(room, participant.playerId);

      realtimeLog(
        "Player backgrounded:",
        roomId,
        participant.playerId
      );
    }
  );

  socket.on(
    "player_foregrounded",
    (payload = {}) => {
      const fallbackActive =
        activeRooms.get(socket.id);

      const roomId = String(
        payload.roomId ||
          fallbackActive?.roomId ||
          ""
      ).trim();

      const room =
        realtimeRooms.get(roomId);

      const playerId =
        fallbackActive?.playerId ||
        roomParticipants(room).find(
          (item) =>
            item.socketId ===
            socket.id
        )?.playerId;

      const participant =
        getParticipant(
          room,
          playerId
        );

      if (!room || !participant) {
        return;
      }

      if (
        room.resolved &&
        room.loserPlayerId ===
          participant.playerId
      ) {
        socket.emit(
          "resume_error",
          {
            code:
              "RECONNECT_EXPIRED",
            message:
              "1 dakika içinde oyuna dönmediğiniz için mağlup sayıldınız.",
            opponentFinishedMs:
              Number(
                getOpponentParticipant(
                  room,
                  participant.playerId
                )?.elapsedMs || 0
              ),
          }
        );

        return;
      }

      clearParticipantAwayState(
        room,
        participant.playerId
      );

      realtimeLog(
        "Player foregrounded:",
        roomId,
        participant.playerId
      );
    }
  );

  socket.on(
    "create_friend_room",
    async (payload = {}) => {
      expireOldPrivateRooms();

      const gameKey = normalizeBaseGameKey(payload.gameKey);

      const difficulty = String(
        payload.difficulty ||
          "Medium"
      );

      const identity = await authenticatedSocketPlayerFromDatabase(socket, payload, "friend_room_error");
      if (!identity) return;
      const player = identity.player;

      const puzzle = generatePuzzleForGame(gameKey, difficulty);

      removeFromAllQueues(
        socket.id,
        player.id
      );

      removePrivateRoomsForSocket(
        socket.id,
        false
      );
      removeOpenTablesForSocket(socket.id);

      leaveRoomAsCancel(socket);

      const roomCode =
        generateUniqueRoomCode();

      privateRooms.set(
        roomCode,
        {
          roomCode,
          ownerSocketId: socket.id,
          gameKey,
          difficulty,
          player,
          puzzle,
          createdAt: Date.now(),
        }
      );

      socket.emit(
        "friend_room_created",
        {
          roomCode,
          gameKey,
          difficulty,
        }
      );

      realtimeLog(
        "Friend room created:",
        roomCode,
        socket.id,
        queueKey(
          gameKey,
          difficulty
        )
      );
    }
  );

  socket.on(
    "join_friend_room",
    async (payload = {}) => {
      expireOldPrivateRooms();

      const roomCode =
        normalizeRoomCode(
          payload.roomCode
        );

      const room =
        privateRooms.get(roomCode);

      if (
        !roomCode ||
        roomCode.length !== 6
      ) {
        socket.emit(
          "friend_room_error",
          {
            message:
              "Geçerli 6 haneli oda kodu gir.",
          }
        );

        return;
      }

      if (!room) {
        socket.emit(
          "friend_room_error",
          {
            message:
              "Oda bulunamadı. Kodu kontrol edip tekrar deneyin.",
          }
        );

        return;
      }

      if (
        room.ownerSocketId ===
        socket.id
      ) {
        socket.emit(
          "friend_room_error",
          {
            message:
              "Kendi oluşturduğun odaya aynı cihazdan katılamazsın.",
          }
        );

        return;
      }

      const ownerSocket =
        io.sockets.sockets.get(
          room.ownerSocketId
        );

      if (!ownerSocket) {
        privateRooms.delete(
          roomCode
        );

        socket.emit(
          "friend_room_error",
          {
            message:
              "Oda sahibi bağlantıdan ayrılmış.",
          }
        );

        return;
      }

      const identity = await authenticatedSocketPlayerFromDatabase(socket, payload, "friend_room_error");
      if (!identity) return;
      const player = identity.player;

      removeFromAllQueues(
        socket.id,
        player.id
      );

      removePrivateRoomsForSocket(
        socket.id,
        false
      );
      removeOpenTablesForSocket(socket.id);

      leaveRoomAsCancel(socket);

      try {
        await consumeGameRightsForPlayers([player.id, room.player.id], room.difficulty, minimumTwoPlayerStake(room.difficulty), room.gameKey);
      } catch (error) {
        const message = error.message || "İki oyunculu oyun hakkı doğrulanamadı.";
        socket.emit("friend_room_error", { code: error.publicCode || "NO_GAME_RIGHT", message });
        ownerSocket.emit("friend_room_error", { code: error.publicCode || "NO_GAME_RIGHT", message });
        return;
      }

      privateRooms.delete(roomCode);

      const realtimeRoom =
        createRealtimeRoom(
          socket,
          player,
          ownerSocket,
          room.player,
          room.gameKey,
          room.difficulty,
          room.puzzle
        );

      realtimeRoom.isFriend = true;

      socket.emit(
        "match_found",
        {
          roomId:
            realtimeRoom.roomId,
          roomCode,

          opponent: {
            name:
              room.player.name,
            country:
              room.player.country,
            matchKey: matchmakingPlayerKey(room.player.id),
          },

          puzzle: room.puzzle,
        }
      );

      ownerSocket.emit(
        "match_found",
        {
          roomId:
            realtimeRoom.roomId,
          roomCode,

          opponent: {
            name: player.name,
            country:
              player.country,
            matchKey: matchmakingPlayerKey(player.id),
          },

          puzzle: room.puzzle,
        }
      );

      realtimeLog(
        "Friend match found:",
        roomCode,
        realtimeRoom.roomId,
        queueKey(
          room.gameKey,
          room.difficulty
        )
      );
    }
  );

  socket.on(
    "player_resume_checkpoint",
    async (payload = {}) => {
      const roomId = String(payload.roomId || "").trim();
      const room = realtimeRooms.get(roomId);
      const active = activeRooms.get(socket.id);
      const playerId = active?.playerId || roomParticipants(room).find((item) => item.socketId === socket.id)?.playerId;
      const participant = getParticipant(room, playerId);
      if (!room || !participant || room.resolved || participant.isBot || participant.finishedAt) return;
      if (!(await socketHasActiveGameplaySession(socket, participant.playerId, "match_error"))) return;
      if (Number(payload.roundIndex ?? room.roundIndex) !== room.roundIndex) return;

      const gameKey = normalizeBaseGameKey(payload.gameKey || room.gameKey);
      if (gameKey !== normalizeBaseGameKey(room.gameKey)) return;
      const board = payload && typeof payload.board === "object" && payload.board ? payload.board : null;
      if (!board || !Array.isArray(board.numberSlots) || !Array.isArray(board.operatorSlots)) return;
      if (board.numberSlots.length > 2048 || board.operatorSlots.length > 256) {
        socket.emit("match_error", { code: "RESUME_CHECKPOINT_TOO_LARGE", message: "Yeniden bağlanma checkpoint'i çok büyük." });
        return;
      }

      const numberSlots = [];
      for (const value of board.numberSlots) {
        if (value == null) {
          numberSlots.push(null);
          continue;
        }
        const parsed = Number(value);
        if (!Number.isSafeInteger(parsed) || parsed < -2_147_483_648 || parsed > 2_147_483_647) return;
        numberSlots.push(parsed);
      }
      const operatorSlots = [];
      for (const value of board.operatorSlots) {
        if (value == null) {
          operatorSlots.push(null);
          continue;
        }
        if (typeof value !== "string" || value.length > 32) return;
        operatorSlots.push(value);
      }

      const checkpoint = {
        roundIndex: room.roundIndex,
        gameKey,
        updatedAtMillis: Date.now(),
        board: { numberSlots, operatorSlots },
      };
      if (Buffer.byteLength(JSON.stringify(checkpoint), "utf8") > 64 * 1024) {
        socket.emit("match_error", { code: "RESUME_CHECKPOINT_TOO_LARGE", message: "Yeniden bağlanma checkpoint'i çok büyük." });
        return;
      }

      // Assignment intentionally replaces the previous checkpoint. We keep one latest state,
      // not a growing list of moves or historical snapshots.
      if(gameKey==="number_route") {
        if(numberSlots.length!==36||operatorSlots.length!==0||!Number.isInteger(numberSlots[0])||numberSlots[0]<0||numberSlots[0]>30||![0,1].includes(numberSlots[3])||!Number.isInteger(numberSlots[4])||numberSlots[4]<0||numberSlots[4]>Math.max(0,Date.now()-Number(room.startsAtMillis||room.createdAt))+1000||!Number.isInteger(numberSlots[5])||numberSlots[5]<0||numberSlots[5]>9999)return;
        const count=numberSlots[0];const evaluated=count===0?{correct:0,mistakes:0}:routeEvaluate(room.puzzle,{choices:numberSlots.slice(6,6+count)});if(!evaluated||evaluated.correct!==numberSlots[1]||evaluated.mistakes!==numberSlots[2])return;
        const prev=participant.resumeCheckpoint?.board?.numberSlots;if(prev && (prev[0]>count || prev[0]===count&&prev[4]>numberSlots[4]))return;
      }
      if(gameKey==="factor_blocks"){
        const prior=participant.resumeCheckpoint?.board?.numberSlots;const clean=numberSlots.length===1&&numberSlots[0]===null?[]:numberSlots;const old=prior?.filter(v=>v!==null)||[];if(!f15BlockReplay(room.puzzle,clean)||operatorSlots.length!==0||old.some((v,i)=>v!==clean[i]))return;
      }
      if(gameKey==="target_range"){
        const evaluated=numberSlots.length===1&&numberSlots[0]===null?{count:0}:rangeStatus(room.puzzle,numberSlots);
        if(!evaluated || operatorSlots.length!==0)return;
        const prior=participant.resumeCheckpoint?.board?.numberSlots;
        if(prior && Number(prior[0]||0)>evaluated.count)return;
      }
      participant.resumeCheckpoint = checkpoint;
      if (participant.awaySince || participant.backgrounded === true) {
        scheduleDigitAttackAwayFlow(room, participant.playerId);
      }
    }
  );

  socket.on(
    "player_progress",
    async (payload = {}) => {
      const roomId = String(payload.roomId || "").trim();
      const room = realtimeRooms.get(roomId);
      const active = activeRooms.get(socket.id);
      const playerId = active?.playerId || roomParticipants(room).find((item) => item.socketId === socket.id)?.playerId;
      const participant = getParticipant(room, playerId);
      if (!room || !participant || room.resolved || participant.isBot) return;
      if (!(await socketHasActiveGameplaySession(socket, participant.playerId, "match_error"))) return;
      if (Number(payload.roundIndex ?? room.roundIndex) !== room.roundIndex) return;

      const gameKey = normalizeBaseGameKey(room.gameKey);
      if (gameKey !== "merge_5120" && gameKey !== "digit_hunt") return;
      const baseMoveCount = Number(payload.baseMoveCount ?? 0);
      if (!Number.isSafeInteger(baseMoveCount) || baseMoveCount < 0) return;
      const moves = Array.isArray(payload.moves) ? payload.moves : [];
      if (moves.length > 512) {
        socket.emit("match_error", { code: "PROGRESS_PACKET_TOO_LARGE", message: "İlerleme paketi çok büyük." });
        return;
      }

      const existing = participant.progressState &&
        participant.progressState.roundIndex === room.roundIndex &&
        participant.progressState.gameKey === gameKey
          ? participant.progressState.checkpoint
          : null;

      const state = gameKey === "merge_5120"
        ? merge5120ApplyCheckpointMoves(room.puzzle, existing, baseMoveCount, moves)
        : digitHuntApplyCheckpointMoves(room.puzzle, existing, baseMoveCount, moves);
      if (!state) {
        socket.emit("match_error", { code: "INVALID_PROGRESS", message: "Oyun ilerlemesi doğrulanamadı." });
        return;
      }

      const checkpoint = gameKey === "merge_5120"
        ? merge5120InfiniteCheckpointPayload(state)
        : digitHuntInfiniteCheckpointPayload(state);
      participant.progressState = { roundIndex: room.roundIndex, gameKey, checkpoint };
      socket.emit("player_progress_ack", {
        roomId: room.roomId,
        roundIndex: room.roundIndex,
        gameKey,
        ...checkpoint,
      });
    }
  );

  socket.on(
    "player_finished",
    async (payload = {}) => {
      const roomId = String(payload.roomId || "").trim();
      const room = realtimeRooms.get(roomId);
      const active = activeRooms.get(socket.id);
      const playerId = active?.playerId || roomParticipants(room).find((item) => item.socketId === socket.id)?.playerId;
      const participant = getParticipant(room, playerId);

      if (!room || !participant || room.resolved || participant.isBot) return;
      if (!(await socketHasActiveGameplaySession(socket, participant.playerId, "match_error"))) return;
      if (Number(payload.roundIndex ?? room.roundIndex) !== room.roundIndex) return;
      if (Date.now() < Number(room.startsAtMillis || room.createdAt || 0)) {
        socket.emit("match_error", { code: "MATCH_NOT_STARTED", message: "Hazırlık geri sayımı henüz tamamlanmadı." });
        return;
      }
      if (room.roundIndex === 0) participant.firstRoundPlayStarted = true;
      const baseGameKey = normalizeBaseGameKey(room.gameKey);
      let checkpointState = null;
      let validAnswer = false;
      if (baseGameKey === "merge_5120" || baseGameKey === "digit_hunt") {
        const answer = payload.answer || {};
        const hasCheckpointAnswer = Array.isArray(answer.board) &&
          Number.isSafeInteger(Number(answer.baseMoveCount)) &&
          Number.isSafeInteger(Number(answer.totalMoveCount));
        if (hasCheckpointAnswer) {
          const existing = participant.progressState &&
            participant.progressState.roundIndex === room.roundIndex &&
            participant.progressState.gameKey === baseGameKey
              ? participant.progressState.checkpoint
              : null;
          checkpointState = baseGameKey === "merge_5120"
            ? merge5120ApplyCheckpointMoves(room.puzzle, existing, answer.baseMoveCount, answer.moves)
            : digitHuntApplyCheckpointMoves(room.puzzle, existing, answer.baseMoveCount, answer.moves);
          validAnswer = baseGameKey === "merge_5120"
            ? merge5120AnswerMatchesState(checkpointState, answer)
            : digitHuntAnswerMatchesCheckpointState(checkpointState, answer);
          if (validAnswer && checkpointState) {
            participant.progressState = {
              roundIndex: room.roundIndex,
              gameKey: baseGameKey,
              checkpoint: baseGameKey === "merge_5120"
                ? merge5120InfiniteCheckpointPayload(checkpointState)
                : digitHuntInfiniteCheckpointPayload(checkpointState),
            };
          }
        } else {
          // Eski istemciler maçın bütün hamlelerini göndermeye devam edebilir.
          validAnswer = validateChallengeAnswer(room.puzzle, payload.numberSlots, payload.operators, answer);
        }
      } else {
        validAnswer = validateChallengeAnswer(room.puzzle, payload.numberSlots, payload.operators, payload.answer);
      }
      if (!validAnswer) {
        socket.emit("match_error", { code: "INVALID_SOLUTION", message: "Gönderilen cevap sunucuda doğrulanamadı." });
        return;
      }

      const elapsedMs = Math.max(1, Date.now() - Number(room.startsAtMillis || room.createdAt));
      if(baseGameKey==="prime_balloons"&&!primeHitsAvailable(room.puzzle,payload.answer?.grid,elapsedMs)){
        socket.emit("match_error",{code:"INVALID_SOLUTION",message:"Henüz oluşmamış balon seçimi."});return;
      }
      if(baseGameKey==="target_range" && elapsedMs+1800<rangeMinimumMs(room.puzzle,payload.answer.grid)){
        socket.emit("match_error",{code:"INVALID_SOLUTION",message:"İşlemler henüz tamamlanmadı."});return;
      }
      let winningAnswer = checkpointState
        ? (baseGameKey === "merge_5120"
            ? merge5120StateReached729(checkpointState)
            : digitHuntStateFinishedFiniteRun(room.puzzle, checkpointState))
        : challengeAnswerIsWinning(room.puzzle, payload.numberSlots, payload.operators, payload.answer);
      if (!checkpointState && baseGameKey === "merge_5120") winningAnswer = merge5120AnswerReached729(room.puzzle, payload.answer || {});
      if (!checkpointState && baseGameKey === "digit_hunt") winningAnswer = digitHuntAnswerFinishedFiniteRun(room.puzzle, payload.answer || {});

      if (winningAnswer) {
        registerRealtimeRoundFinish(room, participant, elapsedMs);
      } else {
        registerRealtimeRoundLoss(
          room,
          participant,
          elapsedMs,
          normalizeBaseGameKey(room.gameKey) === "shortest_path" ? "wrong_route" :
            ["digit_attack","number_route","prime_balloons","mine_field","target_range"].includes(normalizeBaseGameKey(room.gameKey)) ? "three_mistakes" : "wrong_answer"
        );
      }
    }
  );

  socket.on(
    "cancel_match",
    () => {
      removeFromAllQueues(socket.id);

      removePrivateRoomsForSocket(
        socket.id,
        false
      );
      removeOpenTablesForSocket(socket.id);

      leaveRoomAsCancel(socket);
    }
  );

  socket.on(
    "disconnect",
    (reason) => {
      realtimeLog(
        "Socket disconnected:",
        socket.id,
        reason
      );

      removeFromAllQueues(socket.id);

      removePrivateRoomsForSocket(
        socket.id,
        false
      );
      removeOpenTablesForSocket(socket.id);

      markSocketDisconnected(socket);
    }
  );
});

async function migrateAndDropLegacyTaskEvents() {
  if (!pool) return;

  const exists = await pool.query(
    `SELECT to_regclass('public.player_task_events') AS table_name`
  );
  if (!exists.rows[0]?.table_name) return;

  const players = await pool.query(
    `SELECT DISTINCT player_id FROM player_task_events ORDER BY player_id`
  );

  for (const row of players.rows) {
    const playerId = String(row.player_id || "").trim();
    if (!playerId) continue;
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await ensureAuthenticatedPlayer(client, playerId);
      const current = await client.query(
        `SELECT daily_key, daily_state, weekly_key, weekly_state,
                monthly_key, monthly_state, game_totals, recent_sources
         FROM player_task_state
         WHERE player_id = $1
         FOR UPDATE`,
        [playerId]
      );
      const legacy = await client.query(
        `SELECT source_key, event_type, game_key, multiplayer, won, occurred_at
         FROM player_task_events
         WHERE player_id = $1
         ORDER BY occurred_at ASC`,
        [playerId]
      );

      if (legacy.rowCount > 0 && current.rowCount === 0) {
        const aggregate = aggregateLegacyTaskEvents(legacy.rows, new Date());
        await persistTaskAggregateState(client, playerId, aggregate);
      } else if (legacy.rowCount > 0 && current.rowCount > 0) {
        // Normal eski akış aggregate oluşturduktan sonra ham eventleri siliyordu.
        // İkisi birden kalmışsa çifte sayım/ödül üretmemek için mevcut aggregate'i authoritative kabul et.
        console.warn(`Legacy task events already have aggregate state; dropping stale rows for ${playerId}.`);
      }

      await client.query(`DELETE FROM player_task_events WHERE player_id = $1`, [playerId]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  await pool.query(`DROP TABLE IF EXISTS player_task_events`);
  await pool.query(
    `INSERT INTO schema_migrations (migration_id)
     VALUES ('task_events_removed_v1_20260813')
     ON CONFLICT (migration_id) DO NOTHING`
  );
}

async function migrateAndDropLegacyTaskClaims() {
  if (!pool) return;
  const exists = await pool.query(
    `SELECT to_regclass('public.player_task_claims') AS table_name`
  );
  if (!exists.rows[0]?.table_name) return;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Eski ayrı claim satırlarından yalnız hâlen aktif olan günlük/haftalık/aylık dönemi taşı.
    // Geçmiş dönem claim'leri artık hiçbir kararı etkilemediği için tarihsel satırları kopyalamak gerekmez.
    for (const { periodType, keyColumn, stateColumn } of [
      { periodType: 'daily', keyColumn: 'daily_key', stateColumn: 'daily_state' },
      { periodType: 'weekly', keyColumn: 'weekly_key', stateColumn: 'weekly_state' },
      { periodType: 'monthly', keyColumn: 'monthly_key', stateColumn: 'monthly_state' },
    ]) {
      await client.query(
        `UPDATE player_task_state AS pts
         SET ${stateColumn} = jsonb_set(
               COALESCE(pts.${stateColumn}, '{}'::jsonb),
               '{claimed}',
               COALESCE((
                 SELECT jsonb_object_agg(c.task_code, to_jsonb(TRUE))
                 FROM player_task_claims c
                 WHERE c.player_id = pts.player_id
                   AND c.period_type = $1
                   AND c.period_key = pts.${keyColumn}
               ), '{}'::jsonb),
               true
             ),
             updated_at = NOW()
         WHERE EXISTS (
           SELECT 1 FROM player_task_claims c
           WHERE c.player_id = pts.player_id
             AND c.period_type = $1
             AND c.period_key = pts.${keyColumn}
         )`,
        [periodType]
      );
    }

    await client.query(`DROP TABLE IF EXISTS player_task_claims`);
    await client.query(
      `INSERT INTO schema_migrations (migration_id)
       VALUES ('task_claims_embedded_v1_20260813')
       ON CONFLICT (migration_id) DO NOTHING`
    );
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

// Kullanıcı isteği: 90 gün boyunca hiçbir sunucu işlemi/etkinliği olmayan unlinked guest silinir.
const GUEST_RETENTION_DAYS = 90;
const GUEST_ACTIVITY_TOUCH_DAYS = Math.max(
  1,
  Math.min(30, Number(process.env.GUEST_ACTIVITY_TOUCH_DAYS || 7) || 7)
);
const GUEST_ACTIVITY_TOUCH_MS = GUEST_ACTIVITY_TOUCH_DAYS * 24 * 60 * 60_000;

const CHALLENGE_RESULT_RETENTION_MS = Math.max(
  60 * 60_000,
  Math.min(7 * 24 * 60 * 60_000, Number(process.env.CHALLENGE_RESULT_RETENTION_MS || 6 * 60 * 60_000) || 6 * 60 * 60_000)
);
const CHALLENGE_EXPIRED_GRACE_MS = 6 * 60 * 60_000;

async function runDatabaseMaintenanceTask(taskKey, minIntervalMs, work) {
  if (!pool) return { ran: false, value: null };
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `INSERT INTO maintenance_state (task_key, last_run_at)
       VALUES ($1, TO_TIMESTAMP(0))
       ON CONFLICT (task_key) DO NOTHING`,
      [taskKey]
    );
    const gate = await client.query(
      `SELECT last_run_at FROM maintenance_state WHERE task_key = $1 FOR UPDATE`,
      [taskKey]
    );
    const lastRunMillis = new Date(gate.rows[0]?.last_run_at || 0).getTime();
    if (Number.isFinite(lastRunMillis) && Date.now() - lastRunMillis < minIntervalMs) {
      await client.query('COMMIT');
      return { ran: false, value: null };
    }
    const value = await work(client);
    await client.query(
      `UPDATE maintenance_state SET last_run_at = NOW() WHERE task_key = $1`,
      [taskKey]
    );
    await client.query('COMMIT');
    return { ran: true, value };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

async function cleanupPersistentEphemeralData() {
  if (!pool) return;
  try {
    await runDatabaseMaintenanceTask('secure_challenge_cleanup', 2 * 60 * 60_000, (client) =>
      client.query(
        `DELETE FROM secure_game_challenges
         WHERE (completed_at IS NOT NULL AND completed_at < NOW() - ($1 * INTERVAL '1 millisecond'))
            OR (completed_at IS NULL AND expires_at < NOW() - ($2 * INTERVAL '1 millisecond'))`,
        [CHALLENGE_RESULT_RETENTION_MS, CHALLENGE_EXPIRED_GRACE_MS]
      )
    );
  } catch (error) {
    console.error("ephemeral PostgreSQL cleanup error:", error);
  }
}

async function cleanupStaleGuestAccounts() {
  if (!pool) return;
  try {
    // Yalnız PGS'ye bağlanmamış guest hesapları silinir. Son etkinlik; credential coarse-touch,
    // profil/skor/progress/görev/challenge ve gameplay session zamanlarının en yenisidir.
    // maintenance_state kapısı nedeniyle restart veya çoklu instance ağır sorguyu tekrar çalıştırmaz.
    const maintenance = await runDatabaseMaintenanceTask('stale_guest_cleanup', 24 * 60 * 60_000, (client) => client.query(
      `WITH stale AS (
         SELECT gc.guest_id
         FROM guest_credentials gc
         JOIN players pl ON pl.player_id = gc.guest_id
         JOIN player_progress pp ON pp.player_id = gc.guest_id
         LEFT JOIN player_task_state pts ON pts.player_id = gc.guest_id
         WHERE gc.linked_player_id IS NULL
           AND gc.guest_id LIKE 'guest_%'
           -- Partial index bu ilk koşulla 90 günden yeni guest'leri pahalı alt sorgulara sokmaz.
           AND gc.updated_at < NOW() - ($1::integer * INTERVAL '1 day')
           AND GREATEST(
             gc.updated_at,
             pl.updated_at,
             pp.updated_at,
             COALESCE(pts.updated_at, '1970-01-01'::timestamptz),
             COALESCE((
               SELECT MAX(gp.updated_at)
               FROM player_game_progress gp
               WHERE gp.player_id = gc.guest_id
             ), '1970-01-01'::timestamptz),
             COALESCE((
               SELECT MAX(GREATEST(ch.created_at, COALESCE(ch.completed_at, ch.created_at)))
               FROM secure_game_challenges ch
               WHERE ch.player_id = gc.guest_id
             ), '1970-01-01'::timestamptz),
             COALESCE((
               SELECT MAX(gs.expires_at)
               FROM player_game_sessions gs
               WHERE gs.player_id = gc.guest_id
             ), '1970-01-01'::timestamptz)
           ) < NOW() - ($1::integer * INTERVAL '1 day')
           AND NOT EXISTS (
             SELECT 1 FROM player_game_sessions active_gs
             WHERE active_gs.player_id = gc.guest_id AND active_gs.expires_at > NOW()
           )
           AND NOT EXISTS (
             SELECT 1 FROM secure_game_challenges active_ch
             WHERE active_ch.player_id = gc.guest_id
               AND active_ch.completed_at IS NULL
               AND active_ch.expires_at > NOW()
           )
         FOR UPDATE OF gc SKIP LOCKED
       ), deleted_players AS (
         DELETE FROM players p
         USING stale s
         WHERE p.player_id = s.guest_id
         RETURNING p.player_id
       )
       DELETE FROM guest_credentials gc
       USING stale s
       WHERE gc.guest_id = s.guest_id
       RETURNING gc.guest_id`,
      [GUEST_RETENTION_DAYS]
    ));
    const result = maintenance.value;
    if (maintenance.ran && result?.rowCount > 0) {
      console.log(`Stale guest cleanup: ${result.rowCount} hesap silindi (${GUEST_RETENTION_DAYS}+ gün).`);
    }
  } catch (error) {
    console.error('stale guest cleanup error:', error);
  }
}

setInterval(() => {
  expireOldPrivateRooms();
  expireOldOpenTables();
  expireResolvedRooms();
  cleanupBotFallbackEligibility();
}, 60_000).unref();

setInterval(() => {
  cleanupLeaderboardResponseCache();
}, LEADERBOARD_SERVER_CACHE_CLEANUP_INTERVAL_MS).unref();

setInterval(() => {
  cleanupPersistentEphemeralData();
}, 2 * 60 * 60_000).unref();

setInterval(() => {
  cleanupStaleGuestAccounts();
}, 24 * 60 * 60_000).unref();


const PORT = Number(
  process.env.PORT || 10000
);

assertSecurityEnvironment();

initDatabase()
  .then(async () => {
    await migrateAndDropLegacyTaskEvents();
    await migrateAndDropLegacyTaskClaims();
    server.listen(
      PORT,
      "0.0.0.0",
      () => {
        console.log(`Target number matchmaking server running on port ${PORT}`);
        // Ağır bakım sorguları servis açılışını geciktirmez. DB'deki zaman kapısı aynı işi
        // restart/çoklu instance durumunda yeniden çalıştırmayı engeller.
        cleanupPersistentEphemeralData();
        cleanupStaleGuestAccounts();
      }
    );
  })
  .catch((error) => {
    console.error("Database init failed; service will not start:", {
      message: error.message,
      code: error.code,
      detail: error.detail,
      stack: error.stack,
    });
    process.exitCode = 1;
  });
// Sayı Rotası: deterministic, independent question pairs; only the seed is transported.
function routeHash(seed,index,salt) {
  let x=(seed ^ Math.imul(index+1,0x9e3779b9) ^ Math.imul(salt+1,0x85ebca6b))|0;
  x=Math.imul(x^(x>>>16),0x7feb352d); x=Math.imul(x^(x>>>15),0x846ca68b);
  return (x^(x>>>16))>>>0;
}
function routeWave(seed,index,endless) {
  const min=endless&&index<50?1:2;
  const max=!endless||index<300? (endless&&index<50?10:40):index<400?80:index<500?100:150;
  const rand=(salt,n)=>routeHash(seed,index,salt)%n;
  const low=2*min+rand(0,max-3*min);
  const high=low+1+rand(1,Math.min(5,max-min-low));
  function expr(result,salt){
    if(rand(salt,2)===0){const a=min+rand(salt+1,result-2*min+1);return [a,0,result-a];}
    const b=min+rand(salt+1,max-result-min+1);return [result+b,1,b];
  }
  const correct=rand(6,2); return {correct,rows:correct===0?[expr(high,2),expr(low,4)]:[expr(low,2),expr(high,4)]};
}
function generateRoutePuzzle(endless){return {gameKey:"number_route",difficulty:"Standard",target:endless?0:30,numbers:[secureRandomInt(1,1000001),secureRandomInt(2,10)],initialGrid:[]};}
function routeEncoding(p){return p?.gameKey==="number_route"&&[0,30].includes(p.target)&&Array.isArray(p.numbers)&&p.numbers.length===2&&Number.isInteger(p.numbers[0])&&p.numbers[0]>=1&&p.numbers[0]<=1000000&&Number.isInteger(p.numbers[1])&&p.numbers[1]>=2&&p.numbers[1]<=9;}
function routeEvaluate(p,a){
  if(!routeEncoding(p)||!Array.isArray(a?.choices)||a.choices.length<1||(p.target!==0&&a.choices.length>30))return null;
  let correct=0,mistakes=0;for(let i=0;i<a.choices.length;i++){
    const lane=a.choices[i];if(!Number.isInteger(lane)||lane<0||lane>1)return null;
    if(lane===routeWave(p.numbers[0],i,p.target===0).correct)correct++;else mistakes++;
    if(mistakes===3&&i!==a.choices.length-1)return null;
  }
  return {correct,mistakes,terminal:mistakes===3||(p.target===30&&a.choices.length===30),won:p.target===30&&a.choices.length===30&&mistakes<3,reachedWave:a.choices.length};
}
function routeBotPlan(raw,context="two_player"){
  const p=normalizeTwoPlayerFinishProfile(raw),s=p.generalScore,n=p.botGameCount;
  const range=n<5?[240,300]:s<1000?[180,300]:s<10000?[90,180]:s<100000?[60,150]:s<1000000?[35,80]:[25,60];
  const threshold=s<1000?4000:s<10000?3200:s<100000?2500:s<1000000?1500:500; const roll=secureRandomInt(0,10000);
  const loss=n<5?(n===1||n===3):roll<threshold;
  if(n>=5 && !loss && context!=="tournament") {if(roll<threshold+560)return {finishMs:null,leaveMs:secureRandomInt(0,120)*1000};if(roll<threshold+1630)return {finishMs:null,leaveMs:null};}
  return loss?{finishMs:secureRandomInt(12000,range[1]*1000),leaveMs:null,forcedLoss:true,forcedLossReason:"bot_three_mistakes"}:{finishMs:secureRandomInt(range[0]*1000,range[1]*1000),leaveMs:null};
}
function scheduleRouteAway(room,id){
  const p=getParticipant(room,id);if(!p||p.isBot||p.finishedAt||room.resolved||(!p.awaySince&&!p.backgrounded))return;
  clearDigitAttackFlowTimeout(p);
  const start=Number(room.startsAtMillis||room.createdAt||Date.now());
  const cp=p.resumeCheckpoint?.roundIndex===room.roundIndex&&p.resumeCheckpoint?.gameKey==="number_route"?p.resumeCheckpoint.board?.numberSlots:null;
  const count=Number(cp?.[0]||0), lane=cp?.[3]===1?1:0;
  const choices=Array.isArray(cp)&&count>=0&&count<=30?cp.slice(6,6+count):[];
  if(choices.length>=30||choices.length&&(!routeEvaluate(room.puzzle,{choices})||routeEvaluate(room.puzzle,{choices}).terminal))return;
  const elapsed=Math.max(0,Number(cp?.[4]||0)); const fraction=Math.max(0,Math.min(9999,Number(cp?.[5]||0)));
  const impact=start+elapsed+10000-fraction;
  p.digitAttackFlowHandle=setTimeout(()=>{
    p.digitAttackFlowHandle=null;if(room.resolved||p.finishedAt||(!p.awaySince&&!p.backgrounded))return;
    choices.push(lane);const r=routeEvaluate(room.puzzle,{choices});if(!r)return;
    const slots=[choices.length,r.correct,r.mistakes,lane,Math.max(0,impact-start),0,...choices];while(slots.length<36)slots.push(null);
    p.resumeCheckpoint={roundIndex:room.roundIndex,gameKey:"number_route",updatedAtMillis:impact,board:{numberSlots:slots,operatorSlots:[]}};
    if(r.terminal){if(r.won)registerRealtimeRoundFinish(room,p,Math.max(1,impact-start));else registerRealtimeRoundLoss(room,p,Math.max(1,impact-start),"digit_attack_away_three_mistakes");}
    else scheduleRouteAway(room,id);
  },Math.max(0,impact-Date.now()));p.digitAttackFlowHandle.unref?.();
}
