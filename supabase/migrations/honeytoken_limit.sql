-- Cada chave só tem 2 portadores (o dono e o site da empresa), identificados por p_device.
-- Um 3º portador que consulta a chave recebe uma chave-isca "eRRor"; quem usa a isca é banido (IP e dispositivo).
-- p_device: hash do MAC no cliente Python; ID aleatório guardado no aparelho no site e no app (o MAC não chega ao servidor por HTTP).
create table if not exists key_users (key_id text, device text, ip text, first_at timestamptz default now(), primary key (key_id, device));
create table if not exists decoys (decoy_id text primary key, key_id text not null, device text not null, ip text, pub text not null, created_at timestamptz default now(), unique (key_id, device));
create table if not exists bans_device (device text primary key, key_id text, created_at timestamptz default now());
alter table key_users enable row level security; alter table decoys enable row level security; alter table bans_device enable row level security;
revoke all on key_users, decoys, bans_device from anon, authenticated;

create or replace function _banned(p_device text) returns boolean language sql stable security definer set search_path = public as
$$ select exists (select 1 from bans where ip = _ip()) or exists (select 1 from bans_device where device = p_device) $$;

create or replace function _ban(p_device text, p_key_id text) returns void language sql security definer set search_path = public as
$$ insert into bans(ip, key_id) values (_ip(), p_key_id) on conflict do nothing;
   insert into bans_device(device, key_id) values (p_device, p_key_id) on conflict do nothing $$;

-- 'e' + 'RR' + 'o' + 'r' intercalados com caracteres aleatórios (32 no total, como um key_id)
create or replace function _decoy_for(p_key_id text, p_device text) returns table(decoy_id text, pub text)
language plpgsql security definer set search_path = public, extensions as $$
declare r text := md5(random()::text || clock_timestamp()::text) || md5(random()::text);
begin
  insert into decoys(decoy_id, key_id, device, ip, pub)
  values ('e' || substr(r,1,7) || 'RR' || substr(r,8,7) || 'o' || substr(r,15,7) || 'r' || substr(r,22,6), p_key_id, p_device, _ip(),
          replace(encode(gen_random_bytes(1024) || gen_random_bytes(1024) || gen_random_bytes(1024) || gen_random_bytes(512), 'base64'), E'\n', ''))
  on conflict (key_id, device) do nothing;
  return query select d.decoy_id, d.pub from decoys d where d.key_id = p_key_id and d.device = p_device;
end $$;

-- true se o dispositivo é um dos 2 portadores (ou se sobrou vaga e ele passa a ser)
create or replace function _bind(p_key_id text, p_device text) returns boolean language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from key_users where key_id = p_key_id and device = p_device) then return true; end if;
  if (select count(*) from key_users where key_id = p_key_id) >= 2 then return false; end if;
  insert into key_users(key_id, device, ip) values (p_key_id, p_device, _ip()) on conflict do nothing;
  return true;
end $$;

create or replace function _is_decoy(p_id text) returns boolean language sql stable security definer set search_path = public as
$$ select exists (select 1 from decoys where decoy_id = p_id) $$;

drop function if exists get_pub(text, text); drop function if exists lookup_key(text, text); drop function if exists use_key(text); drop function if exists key_status(text);

create or replace function get_pub(p_token text, p_company text, p_device text) returns table(key_id text, pub text)
language plpgsql security definer set search_path = public, extensions as $$
declare k text;
begin
  perform _gate(p_token);
  if _banned(p_device) then raise exception 'ip banido'; end if;
  select x.key_id into k from keys x join companies c on c.id = x.company_id where c.name = p_company and x.status = 'active';
  if k is null then return; end if;
  if not _bind(k, p_device) then return query select * from _decoy_for(k, p_device); return; end if;
  return query select x.key_id, x.pub from keys x where x.key_id = k;
end $$;

create or replace function lookup_key(p_token text, p_key_id text, p_device text) returns table(pub text, status text)
language plpgsql security definer set search_path = public, extensions as $$
declare real_exists boolean;
begin
  perform _gate(p_token);
  if _banned(p_device) then raise exception 'ip banido'; end if;
  if _is_decoy(p_key_id) then perform _ban(p_device, p_key_id); raise exception 'ip banido'; end if;
  select exists (select 1 from keys where key_id = p_key_id) into real_exists;
  if real_exists and not _bind(p_key_id, p_device) then return query select d.pub, 'active'::text from _decoy_for(p_key_id, p_device) d; return; end if;
  return query select k.pub, k.status from keys k where k.key_id = p_key_id;
end $$;

create or replace function use_key(p_key_id text, p_device text) returns text
language plpgsql security definer set search_path = public, extensions as $$
begin
  if _banned(p_device) then return 'banned'; end if;
  if _is_decoy(p_key_id) then perform _ban(p_device, p_key_id); return 'banned'; end if;
  if exists (select 1 from keys where key_id = p_key_id and status = 'revoked') then perform _ban(p_device, p_key_id); return 'banned'; end if;
  if exists (select 1 from keys where key_id = p_key_id) and not _bind(p_key_id, p_device) then return 'limit'; end if;
  return 'ok';
end $$;

create or replace function key_status(p_key_id text, p_device text) returns table(key_id text, status text, replaced_by text)
language plpgsql security definer set search_path = public as $$
begin
  if p_key_id !~ '^[0-9a-zA-Z]{32}$' or _banned(p_device) then return; end if;
  if _is_decoy(p_key_id) then perform _ban(p_device, p_key_id); return; end if;
  if not exists (select 1 from keys where keys.key_id = p_key_id) then return; end if;
  if not _bind(p_key_id, p_device) then return query select d.decoy_id, 'active'::text, null::text from _decoy_for(p_key_id, p_device) d; return; end if;
  return query select k.key_id, k.status, k.replaced_by from keys k where k.key_id = p_key_id;
end $$;

revoke execute on function _banned(text), _ban(text, text), _decoy_for(text, text), _bind(text, text), _is_decoy(text) from public, anon, authenticated;
revoke execute on function get_pub(text, text, text), lookup_key(text, text, text), use_key(text, text), key_status(text, text) from public, anon, authenticated;
grant execute on function get_pub(text, text, text), lookup_key(text, text, text), use_key(text, text), key_status(text, text) to anon, authenticated;

-- O cadastro passa a ser feito pela Edge Function create-company (service_role): o banco gera a chave.
drop function if exists register_company(text, text, text, text, text, text);
create or replace function create_company(p_name text, p_email text, p_deliver_url text, p_token_hash text, p_key_id text, p_pub text, p_ip text)
returns text language plpgsql security definer set search_path = public, extensions as $$
begin
  if (select count(*) from companies where created_ip = p_ip and created_at > now() - interval '1 hour') >= 5 then raise exception 'muitos cadastros deste IP, tente mais tarde'; end if;
  with c as (insert into companies(name, email, deliver_url, token_hash, created_ip) values (p_name, p_email, p_deliver_url, p_token_hash, p_ip) returning id)
  insert into keys(key_id, company_id, pub) select p_key_id, id, p_pub from c;
  return 'ok';
end $$;
revoke execute on function create_company(text, text, text, text, text, text, text) from public, anon, authenticated;
grant execute on function create_company(text, text, text, text, text, text, text) to service_role;
