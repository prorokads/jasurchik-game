begin;

create schema jasurchik_private;
revoke all on schema jasurchik_private from public, anon, authenticated;

create function jasurchik_private.telegram_id_for_user(p_owner uuid)
returns bigint language sql stable set search_path = '' as $$
  select (
    select distinct (i.identity_data->>'id')::bigint
    from auth.identities i
    where i.user_id = p_owner and i.provider = 'custom:telegram'
      and i.identity_data->>'id' ~ '^[1-9][0-9]{0,15}$'
  );
$$;

alter table public.player_pets
  add column pet_id uuid not null default gen_random_uuid(),
  add column telegram_id bigint,
  drop constraint player_pets_pkey;

alter table public.player_pets
  alter column owner drop not null,
  add primary key (pet_id),
  add unique (owner),
  add unique (telegram_id),
  add check (owner is not null or telegram_id is not null);

-- Preserve each existing record and attach the Telegram ID from its provider identity.
update public.player_pets
set telegram_id = jasurchik_private.telegram_id_for_user(owner)
where owner is not null;

create function jasurchik_private.play(
  p_owner uuid, p_telegram_id bigint,
  p_action text, p_species text, p_name text, p_rev bigint, p_request uuid
)
returns jsonb language plpgsql set search_path = '' as $$
declare
  s public.player_pets%rowtype;
  e text;
  moment timestamptz := now();
  changed boolean := false;
begin
  if p_owner is null and p_telegram_id is null then raise exception 'login_required'; end if;
  if p_action is null or p_action not in ('open','adopt','feed','play','sleep','trick') then raise exception 'unknown_action'; end if;
  if p_action = 'adopt' then
    if p_name is null or length(btrim(p_name)) not between 1 and 32 then raise exception 'bad_name'; end if;
    if not exists(select 1 from public.pet_species where id = p_species) then raise exception 'bad_species'; end if;
  end if;

  -- The old OAuth entry point and the Mini App serialize operations by the same Telegram ID.
  perform pg_advisory_xact_lock(hashtextextended(
    coalesce('jasurchik:telegram:' || p_telegram_id::text, 'jasurchik:owner:' || p_owner::text), 0
  ));

  begin
    select * into strict s from public.player_pets
    where owner = p_owner or telegram_id = p_telegram_id
    for update;
  exception when no_data_found then
    if p_action = 'open' then return null; end if;
    if p_action <> 'adopt' then raise exception 'choose_first'; end if;
    insert into public.player_pets(owner,telegram_id,species,name)
      values(p_owner,p_telegram_id,p_species,btrim(p_name)) returning * into s;
  end;

  if (p_owner is not null and s.owner is not null and s.owner <> p_owner)
      or (p_telegram_id is not null and s.telegram_id is not null and s.telegram_id <> p_telegram_id) then
    raise exception 'telegram_identity_conflict';
  end if;
  if (s.owner is null and p_owner is not null) or (s.telegram_id is null and p_telegram_id is not null) then
    update public.player_pets set owner = coalesce(owner,p_owner), telegram_id = coalesce(telegram_id,p_telegram_id)
    where pet_id = s.pet_id returning * into s;
  end if;

  if s.sleep_until <= moment then
    s.events := jsonb_build_array(jsonb_build_object('type','wake','at',s.sleep_until)) || s.events;
    s.energy := least(100,s.energy+40); s.sleep_until := null; s.rev := s.rev+1; changed := true;
    if s.journey = 2 then s.journey := 3; end if;
  end if;
  if p_action not in ('open','adopt') and (p_request is null or p_request is distinct from s.last_request) then
    if p_request is null then raise exception 'request_required'; end if;
    if p_rev is distinct from s.rev then raise exception 'stale'; end if;
    if s.sleep_until is not null then raise exception 'asleep'; end if;
    case p_action
      when 'feed' then
        if s.food = 100 then raise exception 'full'; end if;
        s.food := least(100,s.food+30); if s.journey = 0 then s.journey := 1; end if; e := 'feed';
      when 'play' then
        if s.energy < 15 then raise exception 'tired'; end if;
        s.food := greatest(0,s.food-10); s.energy := s.energy-15; s.joy := least(100,s.joy+30); s.games := s.games+1;
        if s.journey = 1 then s.journey := 2; end if; e := 'play';
      when 'sleep' then
        if s.energy = 100 then raise exception 'rested'; end if;
        s.sleep_until := moment + interval '10 seconds';
      when 'trick' then
        if s.games < 3 then raise exception 'locked'; end if; e := 'trick';
    end case;
    if e is not null then s.events := jsonb_build_array(jsonb_build_object('type',e,'at',moment)) || s.events; end if;
    s.rev := s.rev+1; s.last_request := p_request; changed := true;
  end if;
  if changed then
    while jsonb_array_length(s.events) > 10 loop s.events := s.events - 10; end loop;
    update public.player_pets set food=s.food,joy=s.joy,energy=s.energy,games=s.games,journey=s.journey,
      sleep_until=s.sleep_until,events=s.events,rev=s.rev,last_request=s.last_request where pet_id=s.pet_id;
  end if;
  return to_jsonb(s) - 'owner' - 'last_request' - 'pet_id' - 'telegram_id';
end $$;

create or replace function public.pet_visit(
  p_action text default 'open',p_species text default null,p_name text default null,
  p_rev bigint default null,p_request uuid default null
)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare u uuid := auth.uid();
begin
  if u is null then raise exception 'login_required'; end if;
  return jasurchik_private.play(u,jasurchik_private.telegram_id_for_user(u),p_action,p_species,p_name,p_rev,p_request);
end $$;

create function public.telegram_pet_visit(
  p_telegram_id bigint,p_action text,p_name text default null,p_rev bigint default null,p_request uuid default null
)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare u uuid;
begin
  if p_telegram_id is null or p_telegram_id <= 0 then raise exception 'login_required'; end if;
  select (
    select distinct i.user_id from auth.identities i
    where i.provider = 'custom:telegram' and i.identity_data->>'id' = p_telegram_id::text
  ) into u;
  return jasurchik_private.play(u,p_telegram_id,p_action,'jasurchik',p_name,p_rev,p_request);
end $$;

revoke all on function public.telegram_pet_visit(bigint,text,text,bigint,uuid) from public,anon,authenticated;
grant execute on function public.telegram_pet_visit(bigint,text,text,bigint,uuid) to service_role;

-- The Edge Function must verify both the new Telegram launch and the old Supabase session.
create function public.telegram_link_pet(p_owner uuid, p_telegram_id bigint)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare saved public.player_pets%rowtype;
begin
  if p_owner is null or p_telegram_id is null or p_telegram_id <= 0 then raise exception 'login_required'; end if;
  if not exists (select 1 from auth.identities where user_id = p_owner and provider = 'custom:telegram') then
    raise exception 'legacy_save_missing';
  end if;
  perform pg_advisory_xact_lock(hashtextextended('jasurchik:telegram:' || p_telegram_id::text,0));
  perform pg_advisory_xact_lock(hashtextextended('jasurchik:owner:' || p_owner::text,0));
  select * into saved from public.player_pets where owner = p_owner for update;
  if not found then raise exception 'legacy_save_missing'; end if;
  if (saved.telegram_id is not null and saved.telegram_id <> p_telegram_id)
     or exists (select 1 from public.player_pets where telegram_id = p_telegram_id and pet_id <> saved.pet_id) then
    raise exception 'legacy_save_conflict';
  end if;
  update public.player_pets set telegram_id = p_telegram_id where pet_id = saved.pet_id;
  return jasurchik_private.play(p_owner,p_telegram_id,'open',null,null,null,null);
end $$;

revoke all on function public.telegram_link_pet(uuid,bigint) from public,anon,authenticated;
grant execute on function public.telegram_link_pet(uuid,bigint) to service_role;

commit;
