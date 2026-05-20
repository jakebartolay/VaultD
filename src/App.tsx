import {
  BadgeCheck,
  Camera,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  IdCard,
  KeyRound,
  Lock,
  LogOut,
  NotebookText,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { FormEvent, useEffect, useMemo, useRef, useState } from "react";

type Category = "ids" | "passwords" | "documents" | "notes";

type VaultEntry = {
  id: string;
  category: Category;
  title: string;
  username?: string;
  password?: string;
  issuer?: string;
  identifier?: string;
  expiry?: string;
  url?: string;
  content: string;
  tags: string[];
  image?: string;
  imageName?: string;
  pinHash?: string;
  createdAt: string;
  updatedAt: string;
};

type DraftEntry = Omit<VaultEntry, "id" | "createdAt" | "updatedAt" | "tags"> & {
  tags: string;
  pin: string;
};

type VaultMeta = {
  salt: string;
  verifierIv: string;
  verifier: string;
};

type VaultBlob = {
  iv: string;
  data: string;
};

const META_KEY = "vaultd:meta";
const DATA_KEY = "vaultd:data";
const VAULT_ID_KEY = "vaultd:vault-id";
const ITERATIONS = 250_000;
const API_URL =
  import.meta.env.VITE_VAULTD_API_URL ??
  "http://127.0.0.1/vaultd-api/vault.php";

type RemoteVault = {
  meta: VaultMeta;
  data: VaultBlob;
  updatedAt?: string;
};

const categories: Record<
  Category,
  { label: string; icon: typeof IdCard; tone: string; description: string }
> = {
  ids: {
    label: "IDs",
    icon: IdCard,
    tone: "from-cyan-400 to-emerald-300",
    description: "Passports, licenses, and ID photos",
  },
  passwords: {
    label: "Passwords",
    icon: KeyRound,
    tone: "from-amber-300 to-orange-400",
    description: "Credentials and account recovery details",
  },
  documents: {
    label: "Documents",
    icon: FileText,
    tone: "from-sky-300 to-blue-500",
    description: "Contracts, certificates, and uploads",
  },
  notes: {
    label: "Notes",
    icon: NotebookText,
    tone: "from-violet-300 to-fuchsia-400",
    description: "Private notes and protected details",
  },
};

const emptyDraft: DraftEntry = {
  category: "ids",
  title: "",
  username: "",
  password: "",
  issuer: "",
  identifier: "",
  expiry: "",
  url: "",
  content: "",
  tags: "",
  image: "",
  imageName: "",
  pin: "",
};

function bytesToBase64(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes));
}

function base64ToBytes(value: string) {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

async function deriveKey(password: string, salt: string) {
  const encodedPassword = new TextEncoder().encode(password);
  const baseKey = await crypto.subtle.importKey(
    "raw",
    encodedPassword,
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: base64ToBytes(salt),
      iterations: ITERATIONS,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptText(key: CryptoKey, value: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(value),
  );

  return {
    iv: bytesToBase64(iv),
    data: bytesToBase64(new Uint8Array(encrypted)),
  };
}

async function decryptText(key: CryptoKey, payload: VaultBlob) {
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(payload.iv) },
    key,
    base64ToBytes(payload.data),
  );

  return new TextDecoder().decode(decrypted);
}

async function hashPin(pin: string, entryId: string) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`${entryId}:${pin}`),
  );
  return bytesToBase64(new Uint8Array(digest));
}

function fileToDataUrl(file: File) {
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

function formatDate(date: string) {
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
  }).format(new Date(date));
}

function normalizeVaultId(value: string) {
  return value.trim().toLowerCase();
}

function isValidVaultId(value: string) {
  return /^[a-zA-Z0-9._-]{3,120}$/.test(value);
}

async function fetchRemoteVault(vaultId: string): Promise<RemoteVault | null> {
  const response = await fetch(`${API_URL}?vault_id=${encodeURIComponent(vaultId)}`);
  if (response.status === 404) return null;

  const payload = await response.json();
  if (!response.ok || !payload.ok) {
    throw new Error(payload.error ?? "Unable to load vault from database.");
  }

  return payload.vault;
}

async function saveRemoteVault(vaultId: string, meta: VaultMeta, data: VaultBlob) {
  const response = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ vaultId, meta, data }),
  });
  const payload = await response.json();
  if (!response.ok || !payload.ok) {
    throw new Error(payload.error ?? "Unable to save vault to database.");
  }
}

function App() {
  const [meta, setMeta] = useState<VaultMeta | null>(() => {
    const raw = localStorage.getItem(META_KEY);
    return raw ? JSON.parse(raw) : null;
  });
  const [key, setKey] = useState<CryptoKey | null>(null);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [vaultId, setVaultId] = useState(
    () => localStorage.getItem(VAULT_ID_KEY) ?? "default",
  );
  const [authMode, setAuthMode] = useState<"setup" | "unlock">(() =>
    localStorage.getItem(META_KEY) ? "unlock" : "setup",
  );
  const [activeCategory, setActiveCategory] = useState<Category | "all">("all");
  const [query, setQuery] = useState("");
  const [draft, setDraft] = useState<DraftEntry>(emptyDraft);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [authPassword, setAuthPassword] = useState("");
  const [authConfirm, setAuthConfirm] = useState("");
  const [authError, setAuthError] = useState("");
  const [status, setStatus] = useState("");
  const [revealedPasswords, setRevealedPasswords] = useState<Set<string>>(new Set());
  const [pinEntryId, setPinEntryId] = useState<string | null>(null);
  const [pinValue, setPinValue] = useState("");
  const [pinError, setPinError] = useState("");
  const importRef = useRef<HTMLInputElement>(null);

  const isSetup = authMode === "setup";
  const isUnlocked = Boolean(key);

  const stats = useMemo(() => {
    return (Object.keys(categories) as Category[]).map((category) => ({
      category,
      count: entries.filter((entry) => entry.category === category).length,
    }));
  }, [entries]);

  const filteredEntries = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return entries
      .filter((entry) => activeCategory === "all" || entry.category === activeCategory)
      .filter((entry) => {
        if (!normalized) return true;
        return [
          entry.title,
          entry.username,
          entry.issuer,
          entry.identifier,
          entry.url,
          entry.content,
          entry.tags.join(" "),
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase()
          .includes(normalized);
      })
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }, [activeCategory, entries, query]);

  useEffect(() => {
    if (!key || !meta) return;

    const timeout = window.setTimeout(async () => {
      const encrypted = await encryptText(key, JSON.stringify(entries));
      localStorage.setItem(DATA_KEY, JSON.stringify(encrypted));
      localStorage.setItem(META_KEY, JSON.stringify(meta));
      localStorage.setItem(VAULT_ID_KEY, normalizeVaultId(vaultId));
      try {
        await saveRemoteVault(normalizeVaultId(vaultId), meta, encrypted);
        setStatus("Encrypted vault synced to MySQL");
      } catch {
        setStatus("Saved locally. MySQL sync failed.");
      }
      window.setTimeout(() => setStatus(""), 1600);
    }, 250);

    return () => window.clearTimeout(timeout);
  }, [entries, key, meta, vaultId]);

  async function createVault(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAuthError("");
    const normalizedVaultId = normalizeVaultId(vaultId);

    if (!isValidVaultId(normalizedVaultId)) {
      setAuthError("Use a Vault ID with 3+ letters, numbers, dash, dot, or underscore.");
      return;
    }
    if (authPassword.length < 10) {
      setAuthError("Use at least 10 characters for the master password.");
      return;
    }
    if (authPassword !== authConfirm) {
      setAuthError("Passwords do not match.");
      return;
    }

    try {
      const existingVault = await fetchRemoteVault(normalizedVaultId);
      if (existingVault) {
        setAuthError("That Vault ID already exists. Switch to unlock mode.");
        return;
      }
    } catch {
      setAuthError("Cannot connect to XAMPP API. Check Apache and MySQL.");
      return;
    }

    const salt = bytesToBase64(crypto.getRandomValues(new Uint8Array(16)));
    const newKey = await deriveKey(authPassword, salt);
    const verifier = await encryptText(newKey, "vaultd-verifier");
    const nextMeta = { salt, verifierIv: verifier.iv, verifier: verifier.data };
    const encrypted = await encryptText(newKey, JSON.stringify([]));

    try {
      await saveRemoteVault(normalizedVaultId, nextMeta, encrypted);
    } catch {
      setAuthError("Could not save the new vault to MySQL.");
      return;
    }

    localStorage.setItem(META_KEY, JSON.stringify(nextMeta));
    localStorage.setItem(DATA_KEY, JSON.stringify(encrypted));
    localStorage.setItem(VAULT_ID_KEY, normalizedVaultId);
    setVaultId(normalizedVaultId);
    setMeta(nextMeta);
    setKey(newKey);
    setEntries([]);
    setAuthPassword("");
    setAuthConfirm("");
  }

  async function unlockVault(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const normalizedVaultId = normalizeVaultId(vaultId);

    try {
      setAuthError("");
      if (!isValidVaultId(normalizedVaultId)) {
        setAuthError("Enter a valid Vault ID.");
        return;
      }

      const remoteVault = await fetchRemoteVault(normalizedVaultId);
      const cachedData = localStorage.getItem(DATA_KEY);
      const selectedMeta =
        remoteVault?.meta ??
        (localStorage.getItem(VAULT_ID_KEY) === normalizedVaultId ? meta : null);
      const selectedData =
        remoteVault?.data ??
        (localStorage.getItem(VAULT_ID_KEY) === normalizedVaultId && cachedData
          ? JSON.parse(cachedData)
          : null);

      if (!selectedMeta || !selectedData) {
        setAuthError("Vault ID not found in MySQL.");
        return;
      }

      const nextKey = await deriveKey(authPassword, selectedMeta.salt);
      const verifier = await decryptText(nextKey, {
        iv: selectedMeta.verifierIv,
        data: selectedMeta.verifier,
      });
      if (verifier !== "vaultd-verifier") throw new Error("Invalid password");

      const decrypted = await decryptText(nextKey, selectedData);
      localStorage.setItem(META_KEY, JSON.stringify(selectedMeta));
      localStorage.setItem(DATA_KEY, JSON.stringify(selectedData));
      localStorage.setItem(VAULT_ID_KEY, normalizedVaultId);
      setVaultId(normalizedVaultId);
      setMeta(selectedMeta);
      setEntries(JSON.parse(decrypted));
      setKey(nextKey);
      setAuthPassword("");
      setStatus(remoteVault ? "Loaded from MySQL" : "Loaded local vault cache");
    } catch {
      setAuthError("Unable to unlock VaultD. Check your Vault ID, password, and XAMPP.");
    }
  }

  function lockVault() {
    setKey(null);
    setEntries([]);
    setShowForm(false);
    setEditingId(null);
    setRevealedPasswords(new Set());
  }

  async function saveEntry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const now = new Date().toISOString();
    const id = editingId ?? crypto.randomUUID();
    const pinHash = draft.pin ? await hashPin(draft.pin, id) : undefined;
    const nextEntry: VaultEntry = {
      id,
      category: draft.category,
      title: draft.title.trim(),
      username: draft.username?.trim(),
      password: draft.password,
      issuer: draft.issuer?.trim(),
      identifier: draft.identifier?.trim(),
      expiry: draft.expiry,
      url: draft.url?.trim(),
      content: draft.content.trim(),
      tags: draft.tags
        .split(",")
        .map((tag) => tag.trim())
        .filter(Boolean),
      image: draft.image,
      imageName: draft.imageName,
      pinHash: pinHash ?? entries.find((entry) => entry.id === editingId)?.pinHash,
      createdAt: entries.find((entry) => entry.id === editingId)?.createdAt ?? now,
      updatedAt: now,
    };

    setEntries((current) =>
      editingId
        ? current.map((entry) => (entry.id === editingId ? nextEntry : entry))
        : [nextEntry, ...current],
    );
    setDraft(emptyDraft);
    setEditingId(null);
    setShowForm(false);
  }

  function editEntry(entry: VaultEntry) {
    setDraft({
      category: entry.category,
      title: entry.title,
      username: entry.username ?? "",
      password: entry.password ?? "",
      issuer: entry.issuer ?? "",
      identifier: entry.identifier ?? "",
      expiry: entry.expiry ?? "",
      url: entry.url ?? "",
      content: entry.content,
      tags: entry.tags.join(", "),
      image: entry.image ?? "",
      imageName: entry.imageName ?? "",
      pin: "",
    });
    setEditingId(entry.id);
    setShowForm(true);
  }

  function deleteEntry(id: string) {
    setEntries((current) => current.filter((entry) => entry.id !== id));
  }

  async function handleFile(file?: File) {
    if (!file) return;
    if (!file.type.startsWith("image/")) {
      setStatus("Please choose an image file");
      return;
    }
    const image = await fileToDataUrl(file);
    setDraft((current) => ({ ...current, image, imageName: file.name }));
  }

  async function unlockPin(entry: VaultEntry) {
    if (!entry.pinHash) return;
    const digest = await hashPin(pinValue, entry.id);
    if (digest !== entry.pinHash) {
      setPinError("Incorrect PIN.");
      return;
    }
    setRevealedPasswords((current) => new Set(current).add(entry.id));
    setPinEntryId(null);
    setPinValue("");
    setPinError("");
  }

  function exportVault() {
    const payload = {
      exportedAt: new Date().toISOString(),
      meta: localStorage.getItem(META_KEY),
      data: localStorage.getItem(DATA_KEY),
    };
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = `vaultd-backup-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  async function importVault(file?: File) {
    if (!file) return;
    const text = await file.text();
    const payload = JSON.parse(text);
    if (!payload.meta || !payload.data) {
      setStatus("Backup file is not valid");
      return;
    }
    localStorage.setItem(META_KEY, payload.meta);
    localStorage.setItem(DATA_KEY, payload.data);
    setMeta(JSON.parse(payload.meta));
    lockVault();
    setStatus("Backup imported. Unlock with its master password.");
  }

  if (!isUnlocked) {
    return (
      <main className="min-h-screen bg-[radial-gradient(circle_at_top_left,rgba(45,212,191,.18),transparent_28%),linear-gradient(135deg,#07111f,#0f172a_54%,#111827)] px-4 py-8 text-white">
        <section className="mx-auto grid min-h-[calc(100vh-4rem)] max-w-6xl items-center gap-8 lg:grid-cols-[1.1fr_.9fr]">
          <div className="space-y-8">
            <div className="flex items-center gap-3">
              <div className="grid h-11 w-11 place-items-center rounded-lg border border-cyan-300/30 bg-cyan-300/10">
                <ShieldCheck className="h-6 w-6 text-cyan-200" />
              </div>
              <div>
                <p className="text-sm uppercase tracking-[.3em] text-cyan-100/70">VaultD</p>
                <h1 className="text-4xl font-semibold tracking-tight sm:text-6xl">
                  Encrypted document storage.
                </h1>
              </div>
            </div>
            <p className="max-w-2xl text-lg leading-8 text-slate-300">
              A secure local vault for IDs, credentials, documents, and private
              notes. Your data is encrypted in the browser before it touches
              storage.
            </p>
            <div className="grid gap-3 sm:grid-cols-3">
              {["AES-GCM encryption", "MySQL sync", "PIN-gated entries"].map(
                (item) => (
                  <div
                    className="rounded-lg border border-white/10 bg-white/[.04] p-4 text-sm text-slate-200"
                    key={item}
                  >
                    <BadgeCheck className="mb-3 h-5 w-5 text-emerald-300" />
                    {item}
                  </div>
                ),
              )}
            </div>
          </div>

          <form
            onSubmit={isSetup ? createVault : unlockVault}
            className="rounded-xl border border-white/10 bg-white/[.06] p-6 shadow-2xl shadow-cyan-950/40 backdrop-blur"
          >
            <div className="mb-6 flex items-center gap-3">
              <div className="grid h-10 w-10 place-items-center rounded-lg bg-cyan-300 text-slate-950">
                <Lock className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-xl font-semibold">
                  {isSetup ? "Create master password" : "Unlock VaultD"}
                </h2>
                <p className="text-sm text-slate-300">
                  {isSetup
                    ? "This password derives your encryption key."
                    : "Your key is rebuilt locally from your password."}
                </p>
              </div>
            </div>
            <div className="mb-5 grid grid-cols-2 rounded-lg border border-white/10 bg-slate-950/60 p-1">
              <button
                className={`auth-tab ${authMode === "unlock" ? "active" : ""}`}
                onClick={() => setAuthMode("unlock")}
                type="button"
              >
                Unlock
              </button>
              <button
                className={`auth-tab ${authMode === "setup" ? "active" : ""}`}
                onClick={() => setAuthMode("setup")}
                type="button"
              >
                New vault
              </button>
            </div>
            <label className="field-label" htmlFor="vault-id">
              Vault ID
            </label>
            <input
              id="vault-id"
              className="field mb-4"
              value={vaultId}
              onChange={(event) => setVaultId(event.target.value)}
              autoComplete="username"
              placeholder="default"
              required
            />
            <label className="field-label" htmlFor="password">
              Master password
            </label>
            <input
              id="password"
              className="field"
              type="password"
              value={authPassword}
              onChange={(event) => setAuthPassword(event.target.value)}
              autoComplete={isSetup ? "new-password" : "current-password"}
              required
            />
            {isSetup && (
              <>
                <label className="field-label mt-4" htmlFor="confirm">
                  Confirm password
                </label>
                <input
                  id="confirm"
                  className="field"
                  type="password"
                  value={authConfirm}
                  onChange={(event) => setAuthConfirm(event.target.value)}
                  autoComplete="new-password"
                  required
                />
              </>
            )}
            {authError && <p className="mt-4 text-sm text-rose-200">{authError}</p>}
            <button className="primary-button mt-6 w-full" type="submit">
              <Fingerprint className="h-4 w-4" />
              {isSetup ? "Create encrypted vault" : "Unlock vault"}
            </button>
          </form>
        </section>
      </main>
    );
  }

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-20 border-b border-white/10 bg-slate-950/85 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-4">
          <div className="flex items-center gap-3">
            <div className="grid h-10 w-10 place-items-center rounded-lg border border-cyan-300/30 bg-cyan-300/10">
              <ShieldCheck className="h-5 w-5 text-cyan-200" />
            </div>
            <div>
              <p className="text-xs uppercase tracking-[.28em] text-cyan-200/70">VaultD</p>
              <h1 className="text-xl font-semibold">Secure Vault</h1>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button className="ghost-button" onClick={exportVault} type="button">
              <Download className="h-4 w-4" />
              Export
            </button>
            <button
              className="ghost-button"
              onClick={() => importRef.current?.click()}
              type="button"
            >
              <Upload className="h-4 w-4" />
              Import
            </button>
            <input
              ref={importRef}
              className="hidden"
              type="file"
              accept="application/json"
              onChange={(event) => importVault(event.target.files?.[0])}
            />
            <button className="ghost-button" onClick={lockVault} type="button">
              <LogOut className="h-4 w-4" />
              Lock
            </button>
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-7xl gap-6 px-4 py-6 lg:grid-cols-[280px_1fr]">
        <aside className="space-y-4">
          <div className="rounded-lg border border-white/10 bg-white/[.04] p-4">
            <p className="text-sm text-slate-400">Vault health</p>
            <div className="mt-3 flex items-center gap-3">
              <div className="grid h-11 w-11 place-items-center rounded-lg bg-emerald-300/15 text-emerald-200">
                <Lock className="h-5 w-5" />
              </div>
              <div>
                <p className="font-medium">Encrypted locally</p>
                <p className="text-sm text-slate-400">{status || `${entries.length} saved entries`}</p>
              </div>
            </div>
          </div>

          <nav className="rounded-lg border border-white/10 bg-white/[.04] p-2">
            <button
              className={`category-button ${activeCategory === "all" ? "active" : ""}`}
              onClick={() => setActiveCategory("all")}
              type="button"
            >
              <ShieldCheck className="h-4 w-4" />
              All entries
              <span>{entries.length}</span>
            </button>
            {stats.map(({ category, count }) => {
              const Icon = categories[category].icon;
              return (
                <button
                  className={`category-button ${activeCategory === category ? "active" : ""}`}
                  key={category}
                  onClick={() => setActiveCategory(category)}
                  type="button"
                >
                  <Icon className="h-4 w-4" />
                  {categories[category].label}
                  <span>{count}</span>
                </button>
              );
            })}
          </nav>
        </aside>

        <section className="space-y-6">
          <div className="grid gap-3 md:grid-cols-4">
            {stats.map(({ category, count }) => {
              const Icon = categories[category].icon;
              return (
                <button
                  className="stat-card"
                  key={category}
                  onClick={() => setActiveCategory(category)}
                  type="button"
                >
                  <div className={`stat-icon bg-gradient-to-br ${categories[category].tone}`}>
                    <Icon className="h-5 w-5" />
                  </div>
                  <span>{categories[category].label}</span>
                  <strong>{count}</strong>
                </button>
              );
            })}
          </div>

          <div className="flex flex-col gap-3 sm:flex-row">
            <label className="search-box">
              <Search className="h-4 w-4 text-slate-400" />
              <input
                aria-label="Search vault"
                placeholder="Search titles, tags, issuers, notes..."
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
            </label>
            <button
              className="primary-button"
              onClick={() => {
                setDraft(emptyDraft);
                setEditingId(null);
                setShowForm(true);
              }}
              type="button"
            >
              <Plus className="h-4 w-4" />
              Add entry
            </button>
          </div>

          {showForm && (
            <form className="vault-panel" onSubmit={saveEntry}>
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h2 className="text-lg font-semibold">
                    {editingId ? "Edit vault entry" : "Add vault entry"}
                  </h2>
                  <p className="text-sm text-slate-400">
                    Stored only after encryption with your active vault key.
                  </p>
                </div>
                <button
                  className="icon-button"
                  onClick={() => setShowForm(false)}
                  type="button"
                  aria-label="Close form"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="form-grid mt-5">
                <label>
                  <span className="field-label">Category</span>
                  <select
                    className="field"
                    value={draft.category}
                    onChange={(event) =>
                      setDraft((current) => ({
                        ...current,
                        category: event.target.value as Category,
                      }))
                    }
                  >
                    {Object.entries(categories).map(([value, category]) => (
                      <option key={value} value={value}>
                        {category.label}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  <span className="field-label">Title</span>
                  <input
                    className="field"
                    value={draft.title}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, title: event.target.value }))
                    }
                    required
                  />
                </label>
                <label>
                  <span className="field-label">Username</span>
                  <input
                    className="field"
                    value={draft.username}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, username: event.target.value }))
                    }
                  />
                </label>
                <label>
                  <span className="field-label">Password / Secret</span>
                  <input
                    className="field"
                    value={draft.password}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, password: event.target.value }))
                    }
                    type="password"
                  />
                </label>
                <label>
                  <span className="field-label">Issuer</span>
                  <input
                    className="field"
                    value={draft.issuer}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, issuer: event.target.value }))
                    }
                  />
                </label>
                <label>
                  <span className="field-label">Document / ID number</span>
                  <input
                    className="field"
                    value={draft.identifier}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, identifier: event.target.value }))
                    }
                  />
                </label>
                <label>
                  <span className="field-label">Expiry</span>
                  <input
                    className="field"
                    value={draft.expiry}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, expiry: event.target.value }))
                    }
                    type="date"
                  />
                </label>
                <label>
                  <span className="field-label">URL</span>
                  <input
                    className="field"
                    value={draft.url}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, url: event.target.value }))
                    }
                    type="url"
                  />
                </label>
              </div>

              <label className="mt-4 block">
                <span className="field-label">Private notes</span>
                <textarea
                  className="field min-h-28"
                  value={draft.content}
                  onChange={(event) =>
                    setDraft((current) => ({ ...current, content: event.target.value }))
                  }
                />
              </label>

              <div className="mt-4 grid gap-4 md:grid-cols-3">
                <label>
                  <span className="field-label">Tags</span>
                  <input
                    className="field"
                    placeholder="tax, bank, family"
                    value={draft.tags}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, tags: event.target.value }))
                    }
                  />
                </label>
                <label>
                  <span className="field-label">Optional PIN</span>
                  <input
                    className="field"
                    placeholder={editingId ? "Leave blank to keep PIN" : "4+ digits"}
                    value={draft.pin}
                    onChange={(event) =>
                      setDraft((current) => ({ ...current, pin: event.target.value }))
                    }
                    type="password"
                    minLength={4}
                  />
                </label>
                <label>
                  <span className="field-label">Image upload</span>
                  <input
                    className="field file:mr-3 file:rounded-md file:border-0 file:bg-cyan-300 file:px-3 file:py-1.5 file:text-sm file:font-medium file:text-slate-950"
                    type="file"
                    accept="image/*"
                    onChange={(event) => handleFile(event.target.files?.[0])}
                  />
                </label>
              </div>

              {draft.image && (
                <div className="mt-4 flex items-center gap-3 rounded-lg border border-white/10 bg-slate-900 p-3">
                  <img
                    className="h-16 w-24 rounded-md object-cover"
                    src={draft.image}
                    alt={draft.imageName || "Uploaded document"}
                  />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">{draft.imageName}</p>
                    <p className="text-xs text-slate-400">Stored inside the encrypted vault payload.</p>
                  </div>
                  <button
                    className="icon-button"
                    onClick={() =>
                      setDraft((current) => ({ ...current, image: "", imageName: "" }))
                    }
                    type="button"
                    aria-label="Remove image"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              )}

              <div className="mt-5 flex justify-end gap-2">
                <button className="ghost-button" onClick={() => setShowForm(false)} type="button">
                  Cancel
                </button>
                <button className="primary-button" type="submit">
                  <Lock className="h-4 w-4" />
                  Save encrypted
                </button>
              </div>
            </form>
          )}

          <div className="grid gap-4 xl:grid-cols-2">
            {filteredEntries.map((entry) => {
              const Icon = categories[entry.category].icon;
              const isRevealed = revealedPasswords.has(entry.id) || !entry.pinHash;
              return (
                <article className="vault-card" key={entry.id}>
                  <div className="flex gap-4">
                    <div className={`stat-icon bg-gradient-to-br ${categories[entry.category].tone}`}>
                      <Icon className="h-5 w-5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="truncate text-lg font-semibold">{entry.title}</p>
                          <p className="text-sm text-slate-400">
                            {categories[entry.category].description}
                          </p>
                        </div>
                        <div className="flex shrink-0 gap-1">
                          <button className="icon-button" onClick={() => editEntry(entry)} type="button" aria-label="Edit">
                            <Edit3 className="h-4 w-4" />
                          </button>
                          <button className="icon-button danger" onClick={() => deleteEntry(entry.id)} type="button" aria-label="Delete">
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </div>
                      </div>

                      <div className="mt-4 grid gap-2 text-sm sm:grid-cols-2">
                        {entry.username && <Info label="Username" value={entry.username} />}
                        {entry.issuer && <Info label="Issuer" value={entry.issuer} />}
                        {entry.identifier && <Info label="ID / Number" value={entry.identifier} />}
                        {entry.expiry && <Info label="Expiry" value={formatDate(entry.expiry)} />}
                        {entry.url && <Info label="URL" value={entry.url} />}
                        {entry.password && (
                          <div className="info-box">
                            <span>Password / Secret</span>
                            <div className="flex items-center justify-between gap-2">
                              <strong className="truncate">
                                {isRevealed ? entry.password : "••••••••••••"}
                              </strong>
                              <button
                                className="icon-button compact"
                                onClick={() => {
                                  if (entry.pinHash && !revealedPasswords.has(entry.id)) {
                                    setPinEntryId(entry.id);
                                  } else {
                                    setRevealedPasswords((current) => {
                                      const next = new Set(current);
                                      if (next.has(entry.id)) {
                                        next.delete(entry.id);
                                      } else {
                                        next.add(entry.id);
                                      }
                                      return next;
                                    });
                                  }
                                }}
                                type="button"
                                aria-label="Toggle secret"
                              >
                                {isRevealed ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                              </button>
                            </div>
                          </div>
                        )}
                      </div>

                      {entry.content && (
                        <p className="mt-4 whitespace-pre-wrap rounded-lg border border-white/10 bg-slate-950/70 p-3 text-sm leading-6 text-slate-300">
                          {entry.content}
                        </p>
                      )}

                      {entry.image && (
                        <div className="mt-4 overflow-hidden rounded-lg border border-white/10">
                          <img className="max-h-72 w-full object-cover" src={entry.image} alt={entry.imageName || entry.title} />
                        </div>
                      )}

                      <div className="mt-4 flex flex-wrap items-center gap-2">
                        {entry.pinHash && (
                          <span className="pill">
                            <Lock className="h-3 w-3" />
                            PIN protected
                          </span>
                        )}
                        {entry.image && (
                          <span className="pill">
                            <Camera className="h-3 w-3" />
                            Image
                          </span>
                        )}
                        {entry.tags.map((tag) => (
                          <span className="pill" key={tag}>{tag}</span>
                        ))}
                        <span className="ml-auto text-xs text-slate-500">
                          Updated {formatDate(entry.updatedAt)}
                        </span>
                      </div>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>

          {!filteredEntries.length && (
            <div className="rounded-lg border border-dashed border-white/15 bg-white/[.03] p-10 text-center">
              <Lock className="mx-auto mb-4 h-9 w-9 text-cyan-200" />
              <h2 className="text-xl font-semibold">No vault entries found</h2>
              <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">
                Add your first encrypted ID, credential, document, or private note.
              </p>
            </div>
          )}
        </section>
      </div>

      {pinEntryId && (
        <div className="fixed inset-0 z-40 grid place-items-center bg-slate-950/75 px-4 backdrop-blur">
          <form
            className="w-full max-w-sm rounded-xl border border-white/10 bg-slate-900 p-5 shadow-2xl"
            onSubmit={(event) => {
              event.preventDefault();
              const entry = entries.find((item) => item.id === pinEntryId);
              if (entry) unlockPin(entry);
            }}
          >
            <h2 className="text-lg font-semibold">Enter entry PIN</h2>
            <p className="mt-1 text-sm text-slate-400">This protects the secret field after vault unlock.</p>
            <input
              className="field mt-4"
              value={pinValue}
              onChange={(event) => setPinValue(event.target.value)}
              type="password"
              autoFocus
            />
            {pinError && <p className="mt-3 text-sm text-rose-300">{pinError}</p>}
            <div className="mt-5 flex justify-end gap-2">
              <button className="ghost-button" onClick={() => setPinEntryId(null)} type="button">
                Cancel
              </button>
              <button className="primary-button" type="submit">
                Unlock
              </button>
            </div>
          </form>
        </div>
      )}
    </main>
  );
}

function Info({ label, value }: { label: string; value: string }) {
  return (
    <div className="info-box">
      <span>{label}</span>
      <strong className="truncate">{value}</strong>
    </div>
  );
}

export default App;
