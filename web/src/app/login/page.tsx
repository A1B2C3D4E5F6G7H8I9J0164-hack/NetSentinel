"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Shield, Github, ArrowRight } from "lucide-react";
import { createSupabaseBrowser, isSupabaseConfigured } from "@/lib/supabase";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isSignUp, setIsSignUp] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleEmailAuth(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const supabase = createSupabaseBrowser();
      if (!supabase) {
        localStorage.setItem("netsentinel_demo_auth", "1");
        router.push("/dashboard");
        return;
      }
      const { error: authErr } = isSignUp
        ? await supabase.auth.signUp({ email, password })
        : await supabase.auth.signInWithPassword({ email, password });

      if (authErr) {
        setError(authErr.message);
      } else {
        router.push("/dashboard");
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleGitHubLogin() {
    setError(null);
    const supabase = createSupabaseBrowser();
    if (!supabase) {
      localStorage.setItem("netsentinel_demo_auth", "1");
      router.push("/dashboard");
      return;
    }
    const { error: oauthErr } = await supabase.auth.signInWithOAuth({
      provider: "github",
      options: {
        redirectTo: `${window.location.origin}/auth/callback`,
      },
    });
    if (oauthErr) setError(oauthErr.message);
  }

  function handleDemoAccess() {
    localStorage.setItem("netsentinel_demo_auth", "1");
    router.push("/dashboard");
  }

  return (
    <main className="min-h-screen bg-bg text-text flex items-center justify-center p-6">
      <div className="w-full max-w-md rounded-[10px] border border-border bg-panel p-8">
        <div className="flex items-center justify-between border-b border-border pb-5 mb-6">
          <Link href="/" className="flex items-center gap-2.5 min-h-[44px]">
            <Shield className="h-5 w-5 text-accent" strokeWidth={1.6} />
            <span className="font-semibold tracking-tight text-base">
              NetSentinel
            </span>
          </Link>
          <span className="font-mono text-xs uppercase tracking-[0.08em] text-accent">
            CONSOLE ACCESS
          </span>
        </div>

        <h1 className="text-2xl font-semibold tracking-[-0.02em] mb-2">
          {isSignUp ? "Create Operator Account" : "Operator Sign In"}
        </h1>
        <p className="text-sm text-text-muted mb-6">
          Authenticate via Supabase Auth to inspect live telemetry, alerts, and
          firewall rules.
        </p>

        {error && (
          <div className="mb-4 rounded-[6px] border border-accent/60 bg-surface px-3.5 py-2.5 text-xs text-accent font-mono">
            {error}
          </div>
        )}

        <form onSubmit={handleEmailAuth} className="space-y-4">
          <div>
            <label
              htmlFor="email"
              className="block font-mono text-xs uppercase tracking-[0.06em] text-text-muted mb-1.5"
            >
              Email
            </label>
            <input
              id="email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="operator@netsentinel.local"
              className="w-full rounded-[6px] border border-border-strong bg-surface px-3.5 min-h-[44px] text-sm font-mono text-text focus:outline-none focus:border-accent"
            />
          </div>

          <div>
            <label
              htmlFor="password"
              className="block font-mono text-xs uppercase tracking-[0.06em] text-text-muted mb-1.5"
            >
              Password
            </label>
            <input
              id="password"
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              className="w-full rounded-[6px] border border-border-strong bg-surface px-3.5 min-h-[44px] text-sm font-mono text-text focus:outline-none focus:border-accent"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-[6px] bg-accent text-bg font-medium min-h-[44px] text-sm hover:opacity-90 transition-opacity flex items-center justify-center gap-2 cursor-pointer"
          >
            {loading ? "Authenticating..." : isSignUp ? "Create Account" : "Sign In"}
            <ArrowRight className="h-4 w-4" strokeWidth={1.6} />
          </button>
        </form>

        <div className="my-5 flex items-center gap-3">
          <div className="h-px flex-1 bg-border" />
          <span className="text-xs font-mono text-text-faint">OR</span>
          <div className="h-px flex-1 bg-border" />
        </div>

        <button
          type="button"
          onClick={handleGitHubLogin}
          className="w-full rounded-[6px] border border-border-strong bg-surface hover:bg-hover min-h-[44px] text-sm font-medium text-text transition-colors flex items-center justify-center gap-2 cursor-pointer"
        >
          <Github className="h-4 w-4" strokeWidth={1.6} />
          Continue with GitHub OAuth
        </button>

        {!isSupabaseConfigured && (
          <button
            type="button"
            onClick={handleDemoAccess}
            className="mt-3 w-full rounded-[6px] border border-border bg-surface hover:bg-hover min-h-[44px] text-xs font-mono text-text-secondary transition-colors cursor-pointer"
          >
            Enter Local Console (Supabase env not configured)
          </button>
        )}

        <p className="mt-6 text-center text-xs text-text-muted">
          {isSignUp ? "Already have an account?" : "Need an operator account?"}{" "}
          <button
            type="button"
            onClick={() => setIsSignUp(!isSignUp)}
            className="text-accent hover:underline cursor-pointer"
          >
            {isSignUp ? "Sign In" : "Sign Up"}
          </button>
        </p>
      </div>
    </main>
  );
}
