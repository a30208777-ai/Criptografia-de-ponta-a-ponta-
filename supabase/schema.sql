-- Registro de chaves E2EE: só chaves PÚBLICAS ficam aqui. Privadas nunca entram no banco.
create extension if not exists pgcrypto with schema extensions;

create table if not exists companies (
  id uuid primary key default gen_random_uuid(),
  name text unique not null,
  email text not null,
  deliver_url text not null,      -- URL HTTPS secreta da produção da empresa (recebe a chave privada nova)
  token_hash text not null,       -- sha256 do token de API da empresa
  created_at timestamptz default now()
);
create table if not exists keys (
  key_id text primary key,
  company_id uuid not null references companies(id),
  pub text not null,              -- base64 do pacote público
  status text not null default 'active' check (status in ('active','revoked')),
  created_at timestamptz default now(),
  revoked_at timestamptz
);
create unique index if not exists one_active_key on keys(company_id) where status = 'active';
create table if not exists bans (ip text primary key, key_id text, created_at timestamptz default now());

alter table companies enable row level security;
alter table keys enable row level security;
alter table bans enable row level security;
revoke all on companies, keys, bans from anon, authenticated;  -- só a service_role (GitHub Actions) acessa direto

create or replace function _ip() returns text language sql stable set search_path = pg_catalog as
$$ select coalesce(nullif(split_part(coalesce((nullif(current_setting('request.headers', true), '')::json) ->> 'x-forwarded-for', ''), ',', 1), ''), 'unknown') $$;

create or replace function _gate(p_token text) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare c uuid;
begin
  if exists (select 1 from bans where ip = _ip()) then raise exception 'ip banido'; end if;
  select id into c from companies where token_hash = encode(digest(p_token, 'sha256'), 'hex');
  if c is null then raise exception 'token inválido'; end if;
  return c;
end $$;

-- chave pública ativa de uma empresa (para cifrar para ela)
create or replace function get_pub(p_token text, p_company text) returns table(key_id text, pub text)
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform _gate(p_token);
  return query select k.key_id, k.pub from keys k join companies c on c.id = k.company_id
    where c.name = p_company and k.status = 'active';
end $$;

-- pública + status de qualquer chave (para verificar assinatura de remetente)
create or replace function lookup_key(p_token text, p_key_id text) returns table(pub text, status text)
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform _gate(p_token);
  return query select k.pub, k.status from keys k where k.key_id = p_key_id;
end $$;

-- Todo cliente chama isto ao usar uma chave privada. Chave revogada => IP banido.
-- Sem token de propósito: quem tem só a chave vazada precisa ser pego também.
create or replace function use_key(p_key_id text) returns text
language plpgsql security definer set search_path = public, extensions as $$
begin
  if exists (select 1 from bans where ip = _ip()) then return 'banned'; end if;
  if exists (select 1 from keys where key_id = p_key_id and status = 'revoked') then
    insert into bans(ip, key_id) values (_ip(), p_key_id) on conflict do nothing;
    return 'banned';
  end if;
  return 'ok';
end $$;

grant execute on function get_pub(text, text), lookup_key(text, text), use_key(text) to anon, authenticated;
revoke execute on function _gate(text), _ip() from anon, authenticated, public;
