-- NetSentinel Initial Schema, RLS Policies, and Realtime Publication

create extension if not exists "pgcrypto";

-- 1. Alerts table
create table if not exists public.alerts (
    id uuid primary key default gen_random_uuid(),
    created_at timestamptz not null default now(),
    attack_type text not null,
    source_ip inet not null,
    target_ip inet not null,
    severity text not null check (severity in ('low', 'medium', 'high', 'critical')),
    confidence double precision not null check (confidence >= 0 and confidence <= 1),
    explanation text not null,
    detector text not null default 'rule',
    evidence jsonb not null default '{}'::jsonb
);

create index if not exists idx_alerts_created_at on public.alerts (created_at desc);
create index if not exists idx_alerts_source_ip on public.alerts (source_ip);

-- 2. Blocked IPs table
create table if not exists public.blocked_ips (
    id uuid primary key default gen_random_uuid(),
    ip inet not null unique,
    reason text not null,
    blocked_at timestamptz not null default now(),
    expires_at timestamptz,
    manual boolean not null default false,
    attack_type text,
    backend text not null default 'iptables',
    active boolean not null default true
);

create index if not exists idx_blocked_ips_active on public.blocked_ips (active, blocked_at desc);

-- 3. Flows summary (aggregated per minute)
create table if not exists public.flows_summary (
    id uuid primary key default gen_random_uuid(),
    bucket_minute timestamptz not null unique,
    total_packets bigint not null default 0,
    total_bytes bigint not null default 0,
    active_flows integer not null default 0,
    protocol_counts jsonb not null default '{}'::jsonb,
    top_talkers jsonb not null default '[]'::jsonb
);

create index if not exists idx_flows_summary_bucket on public.flows_summary (bucket_minute desc);

-- 4. Attack runs (simulator audit log)
create table if not exists public.attack_runs (
    id uuid primary key default gen_random_uuid(),
    created_at timestamptz not null default now(),
    attack_type text not null,
    target_ip inet not null,
    duration_sec double precision not null default 3.0,
    status text not null default 'launched',
    triggered_by uuid references auth.users (id) on delete set null
);

-- 5. Model metrics (CIC-IDS2017 ML evaluation snapshots)
create table if not exists public.model_metrics (
    id uuid primary key default gen_random_uuid(),
    trained_at timestamptz not null default now(),
    dataset text not null,
    rf_accuracy double precision not null,
    rf_precision double precision not null,
    rf_recall double precision not null,
    rf_f1 double precision not null,
    iso_precision double precision not null,
    iso_recall double precision not null,
    iso_f1 double precision not null,
    confusion_matrix jsonb not null,
    feature_importance jsonb not null
);

-- Enable Row Level Security on EVERY table
alter table public.alerts enable row level security;
alter table public.blocked_ips enable row level security;
alter table public.flows_summary enable row level security;
alter table public.attack_runs enable row level security;
alter table public.model_metrics enable row level security;

-- Authenticated read policies
create policy "Authenticated users can read alerts"
    on public.alerts for select
    to authenticated
    using (true);

create policy "Authenticated users can read blocked_ips"
    on public.blocked_ips for select
    to authenticated
    using (true);

create policy "Authenticated users can manage blocked_ips"
    on public.blocked_ips for all
    to authenticated
    using (true)
    with check (true);

create policy "Authenticated users can read flows_summary"
    on public.flows_summary for select
    to authenticated
    using (true);

create policy "Authenticated users can read attack_runs"
    on public.attack_runs for select
    to authenticated
    using (true);

create policy "Authenticated users can insert attack_runs"
    on public.attack_runs for insert
    to authenticated
    with check (auth.uid() = triggered_by or triggered_by is null);

create policy "Authenticated users can read model_metrics"
    on public.model_metrics for select
    to authenticated
    using (true);

-- Enable Supabase Realtime for alerts and blocked_ips
do $$
begin
    if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
        alter publication supabase_realtime add table public.alerts;
        alter publication supabase_realtime add table public.blocked_ips;
    end if;
end $$;
