-- Cadastro feito pelo site (chave gerada no navegador) e consulta de status para o redirecionamento "chave exposta".
alter table keys add column if not exists replaced_by text;          -- id da chave que substituiu esta
alter table companies add column if not exists created_ip text;      -- limite de cadastros por IP

create or replace function register_company(p_name text, p_email text, p_deliver_url text, p_token_hash text, p_key_id text, p_pub text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare raw bytea;
begin
  if exists (select 1 from bans where ip = _ip()) then raise exception 'ip banido'; end if;
  if (select count(*) from companies where created_ip = _ip() and created_at > now() - interval '1 hour') >= 5 then raise exception 'muitos cadastros deste IP, tente mais tarde'; end if;
  if p_name !~ '^[A-Za-z0-9 _.-]{2,64}$' then raise exception 'nome inválido'; end if;
  if p_email !~ '^[^@[:space:]]{1,64}@[^@[:space:]]{3,255}$' then raise exception 'e-mail inválido'; end if;
  -- só https com nome de domínio (sem IP nem localhost): a Edge Function envia a chave privada nova para esta URL
  if length(p_deliver_url) > 300 or p_deliver_url !~ '^https://[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(:[0-9]{1,5})?(/[^[:space:]]*)?$' then raise exception 'url de entrega inválida'; end if;
  if p_token_hash !~ '^[0-9a-f]{64}$' then raise exception 'token inválido'; end if;
  raw := decode(p_pub, 'base64');
  if octet_length(raw) <> 3584 then raise exception 'chave pública inválida'; end if;
  if p_key_id <> left(encode(digest(raw, 'sha256'), 'hex'), 32) then raise exception 'key_id não confere com a chave pública'; end if;
  with c as (insert into companies(name, email, deliver_url, token_hash, created_ip) values (p_name, p_email, p_deliver_url, p_token_hash, _ip()) returning id)
  insert into keys(key_id, company_id, pub) select p_key_id, id, replace(encode(raw, 'base64'), E'\n', '') from c;
  return 'ok';
end $$;

-- Status público de uma chave (só status e sucessora; nunca e-mail nem dados da empresa).
create or replace function key_status(p_key_id text) returns table(status text, replaced_by text)
language sql security definer set search_path = public as
$$ select k.status, k.replaced_by from keys k where p_key_id ~ '^[0-9a-f]{32}$' and k.key_id = p_key_id $$;

revoke execute on function register_company(text, text, text, text, text, text), key_status(text) from public, anon, authenticated;
grant execute on function register_company(text, text, text, text, text, text), key_status(text) to anon, authenticated;
