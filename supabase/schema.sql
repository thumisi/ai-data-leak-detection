begin;

create table if not exists public.dlp_scans (
    id bigint generated always as identity primary key,
    owner_id uuid not null references auth.users(id) on delete cascade,
    filename text not null check (char_length(filename) between 1 and 200),
    size_bytes integer not null check (size_bytes between 1 and 1048576),
    findings jsonb not null check (jsonb_typeof(findings) = 'array'),
    risk jsonb not null check (jsonb_typeof(risk) = 'object'),
    created_at timestamptz not null default now()
);

create index if not exists dlp_scans_owner_idx on public.dlp_scans (owner_id);
alter table public.dlp_scans enable row level security;
revoke all on public.dlp_scans from public, anon, authenticated;
grant select, insert on public.dlp_scans to service_role;
grant usage on sequence public.dlp_scans_id_seq to service_role;

create table if not exists public.dlp_incident_reviews (
    scan_id bigint primary key references public.dlp_scans(id) on delete cascade,
    reviewer_id uuid not null references auth.users(id),
    status text not null check (status in ('confirmed', 'false_alarm', 'resolved')),
    note text not null check (char_length(note) <= 500)
);
alter table public.dlp_incident_reviews enable row level security;
revoke all on public.dlp_incident_reviews from public, anon, authenticated;
grant select, insert, update on public.dlp_incident_reviews to service_role;

commit;
