-- "Chave pública": a chave sai do limite de 2 portadores e passa a ser tratada como comprometida (revogada, com chave nova privada).
-- Quem ainda a usa não é banido e continua verificável (status 'active' no lookup); a ativação é feita pela Edge Function make-public.
alter table keys add column if not exists public_mode boolean not null default false;

create or replace function lookup_key(p_token text, p_key_id text, p_device text) returns table(pub text, status text)
language plpgsql security definer set search_path = public, extensions as $$
declare real_exists boolean;
begin
  perform _gate(p_token);
  if _banned(p_device) then raise exception 'ip banido'; end if;
  if _is_decoy(p_key_id) then perform _ban(p_device, p_key_id); raise exception 'ip banido'; end if;
  if exists (select 1 from keys where key_id = p_key_id and public_mode) then return query select k.pub, 'active'::text from keys k where k.key_id = p_key_id; return; end if;
  select exists (select 1 from keys where key_id = p_key_id) into real_exists;
  if real_exists and not _bind(p_key_id, p_device) then return query select d.pub, 'active'::text from _decoy_for(p_key_id, p_device) d; return; end if;
  return query select k.pub, k.status from keys k where k.key_id = p_key_id;
end $$;

create or replace function use_key(p_key_id text, p_device text) returns text
language plpgsql security definer set search_path = public, extensions as $$
begin
  if _banned(p_device) then return 'banned'; end if;
  if _is_decoy(p_key_id) then perform _ban(p_device, p_key_id); return 'banned'; end if;
  if exists (select 1 from keys where key_id = p_key_id and public_mode) then return 'ok'; end if;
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
  if not exists (select 1 from keys where keys.key_id = p_key_id and public_mode) and not _bind(p_key_id, p_device) then
    return query select d.decoy_id, 'active'::text, null::text from _decoy_for(p_key_id, p_device) d; return; end if;
  return query select k.key_id, k.status, k.replaced_by from keys k where k.key_id = p_key_id;
end $$;
