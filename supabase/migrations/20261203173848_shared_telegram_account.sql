-- Auth verifies the Telegram ID token before saving these claims to auth.identities.
do $$
begin
  update auth.custom_oauth_providers
  set custom_claims_allowlist = array_append(coalesce(custom_claims_allowlist, '{}'), 'id'),
      updated_at = now()
  where identifier = 'custom:telegram'
    and enabled and issuer = 'https://oauth.telegram.org' and client_id = '9181038422'
    and not ('id' = any(coalesce(custom_claims_allowlist, '{}')));

  if not exists (
    select 1 from auth.custom_oauth_providers
    where identifier = 'custom:telegram'
      and enabled and issuer = 'https://oauth.telegram.org' and client_id = '9181038422'
      and 'id' = any(custom_claims_allowlist) and 'profile' = any(scopes)
  ) then
    raise exception 'Telegram sign-in must use this bot and the profile scope';
  end if;
end $$;

create view jasurchik_private.telegram_identities with (security_invoker = true) as
select distinct i.user_id, candidate.telegram_id::bigint as telegram_id
from auth.identities i
cross join lateral (values (i.identity_data #>> '{custom_claims,id}')) as candidate(telegram_id)
where i.provider = 'custom:telegram'
  and i.identity_data->>'iss' = 'https://oauth.telegram.org'
  and i.identity_data->'aud' ? '9181038422'
  and candidate.telegram_id ~ '^[1-9][0-9]{0,15}$';

revoke all on jasurchik_private.telegram_identities from public, anon, authenticated;

create or replace function jasurchik_private.telegram_id_for_user(p_owner uuid)
returns bigint language sql stable set search_path = '' as $$
  select (
    select telegram_id from jasurchik_private.telegram_identities where user_id = p_owner
  );
$$;

create function jasurchik_private.play_account(
  p_owner uuid, p_telegram_id bigint,
  p_action text, p_species text, p_name text, p_rev bigint, p_request uuid
)
returns jsonb language plpgsql set search_path = '' as $$
declare browser_id bigint;
begin
  if p_telegram_id is null or p_telegram_id <= 0 then raise exception 'login_required'; end if;
  perform pg_advisory_xact_lock(hashtextextended('jasurchik:telegram:' || p_telegram_id::text,0));
  if p_owner is not null then
    perform pg_advisory_xact_lock(hashtextextended('jasurchik:owner:' || p_owner::text,0));
    select telegram_id into browser_id from public.player_pets where owner = p_owner;
    if browser_id is not null and browser_id <> p_telegram_id then
      raise exception 'telegram_identity_conflict';
    end if;

    -- If both entry points already created a pet, keep the Telegram pet active
    -- and leave the browser record intact.
    if found and browser_id is null and exists (
      select 1 from public.player_pets where telegram_id = p_telegram_id and owner is null
    ) then
      p_owner := null;
    end if;
  end if;
  return jasurchik_private.play(p_owner,p_telegram_id,p_action,p_species,p_name,p_rev,p_request);
end $$;

create or replace function public.pet_visit(
  p_action text default 'open',p_species text default null,p_name text default null,
  p_rev bigint default null,p_request uuid default null
)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  u uuid := auth.uid();
  telegram_id bigint;
begin
  if u is null then raise exception 'login_required'; end if;
  telegram_id := jasurchik_private.telegram_id_for_user(u);
  if telegram_id is null then raise exception 'telegram_reauth_required'; end if;
  return jasurchik_private.play_account(u,telegram_id,p_action,p_species,p_name,p_rev,p_request);
end $$;

create or replace function public.telegram_pet_visit(
  p_telegram_id bigint,p_action text,p_name text default null,p_rev bigint default null,p_request uuid default null
)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare u uuid;
begin
  select (
    select user_id from jasurchik_private.telegram_identities where telegram_id = p_telegram_id
  ) into u;
  return jasurchik_private.play_account(u,p_telegram_id,p_action,'jasurchik',p_name,p_rev,p_request);
end $$;

-- Older cached Mini Apps may still call the linking action. Require the same
-- verified Telegram ID before serving the shared save.
create or replace function public.telegram_link_pet(p_owner uuid, p_telegram_id bigint)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if p_telegram_id is null
     or jasurchik_private.telegram_id_for_user(p_owner) is distinct from p_telegram_id then
    raise exception 'legacy_session_required';
  end if;
  return jasurchik_private.play_account(p_owner,p_telegram_id,'open',null,null,null,null);
end $$;
