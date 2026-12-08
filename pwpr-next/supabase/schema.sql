-- Run once in a NEW test project. Do not run against an existing production schema.
create table public.staff(id uuid primary key references auth.users(id), name text not null, role text not null default 'employee' check(role in ('sm','employee')), active boolean not null default true);
create table public.availability(staff_id uuid references public.staff(id) not null, day date not null, slot text not null check(slot in ('AM','PM')), status text not null check(status in ('On duty','Leave','ICT','Rest day','Medical appointment','Medical leave','OIL','Off-site duty','WFH','Training','Custom reason')), reason text not null default '' check(length(reason)<=200), primary key(staff_id,day,slot));
create table public.activities(id uuid primary key default gen_random_uuid(),name text not null,day date not null,time time not null,pax integer not null check(pax>=0));
create table public.settings(id integer primary key check(id=1),minimum integer check(minimum>=0));
insert into public.settings values(1,null);
create function public.is_active() returns boolean language sql stable security definer set search_path='' as $$ select exists(select 1 from public.staff where id=auth.uid() and active) $$;
create function public.is_sm() returns boolean language sql stable security definer set search_path='' as $$ select exists(select 1 from public.staff where id=auth.uid() and active and role='sm') $$;
revoke all on function public.is_active(),public.is_sm() from public,anon; grant execute on function public.is_active(),public.is_sm() to authenticated;
alter table public.staff enable row level security; alter table public.availability enable row level security; alter table public.activities enable row level security; alter table public.settings enable row level security;
revoke all on public.staff,public.availability,public.activities,public.settings from anon,authenticated;
grant select on public.staff,public.availability,public.activities,public.settings to authenticated;
grant insert on public.staff to authenticated; grant update(name,active) on public.staff to authenticated;
grant insert,update on public.availability,public.activities,public.settings to authenticated;
create policy staff_read on public.staff for select to authenticated using(public.is_active());
create policy staff_add on public.staff for insert to authenticated with check(public.is_sm() and role='employee');
create policy staff_edit on public.staff for update to authenticated using(public.is_sm() and role='employee') with check(public.is_sm() and role='employee');
create policy availability_read on public.availability for select to authenticated using(public.is_active());
create policy availability_add on public.availability for insert to authenticated with check(public.is_active() and (staff_id=auth.uid() or public.is_sm()));
create policy availability_edit on public.availability for update to authenticated using(public.is_active() and (staff_id=auth.uid() or public.is_sm())) with check(public.is_active() and (staff_id=auth.uid() or public.is_sm()));
create policy activities_read on public.activities for select to authenticated using(public.is_active());
create policy activities_add on public.activities for insert to authenticated with check(public.is_active());
create policy activities_edit on public.activities for update to authenticated using(public.is_sm()) with check(public.is_sm());
create policy settings_read on public.settings for select to authenticated using(public.is_active());
create policy settings_add on public.settings for insert to authenticated with check(public.is_sm());
create policy settings_edit on public.settings for update to authenticated using(public.is_sm()) with check(public.is_sm());
-- Dedicated reporting identity: create an Auth user, then add a normal employee profile for it only if using a separate restricted reporting policy. Instead this example uses a manager login, stored privately in Apps Script.
-- Keep custom reasons private: store no confidential information in the shared availability table.
alter table public.availability add constraint public_reason_empty check(reason='');
create table public.private_reasons(staff_id uuid not null,day date not null,slot text not null,reason text not null check(length(reason)<=200),primary key(staff_id,day,slot),foreign key(staff_id,day,slot) references public.availability(staff_id,day,slot) on delete cascade);
alter table public.private_reasons enable row level security;
revoke all on public.private_reasons from anon,authenticated;
grant select,insert,update,delete on public.private_reasons to authenticated;
create policy private_own on public.private_reasons for all to authenticated using(public.is_active() and (staff_id=auth.uid() or public.is_sm())) with check(public.is_active() and (staff_id=auth.uid() or public.is_sm()));
create function public.save_availability(rows jsonb) returns void language plpgsql security invoker set search_path='' as $$
declare r jsonb; sid uuid; d date; s text; st text; why text;
begin
if jsonb_typeof(rows)<>'array' or jsonb_array_length(rows)>734 then raise exception 'Invalid range'; end if;
for r in select value from jsonb_array_elements(rows) loop
sid=(r->>'staff_id')::uuid; d=(r->>'day')::date; s=r->>'slot'; st=r->>'status'; why=coalesce(r->>'reason','');
if st='Custom reason' and length(trim(why))=0 then raise exception 'Reason required'; end if;
insert into public.availability(staff_id,day,slot,status,reason) values(sid,d,s,st,'') on conflict(staff_id,day,slot) do update set status=excluded.status,reason='';
if st='Custom reason' then insert into public.private_reasons values(sid,d,s,why) on conflict(staff_id,day,slot) do update set reason=excluded.reason; else delete from public.private_reasons where staff_id=sid and day=d and slot=s; end if;
end loop; end $$;
revoke all on function public.save_availability(jsonb) from public,anon; grant execute on function public.save_availability(jsonb) to authenticated;
create table public.audit_log(id bigint generated always as identity primary key,actor uuid,table_name text not null,operation text not null,changed_at timestamptz default now());
alter table public.audit_log enable row level security; revoke all on public.audit_log from anon,authenticated; grant select on public.audit_log to authenticated;
create policy audit_read on public.audit_log for select to authenticated using(public.is_sm());
create function public.audit_change() returns trigger language plpgsql security definer set search_path='' as $$ begin insert into public.audit_log(actor,table_name,operation) values(auth.uid(),tg_table_name,tg_op); return null; end $$;
revoke all on function public.audit_change() from public,anon,authenticated;
create trigger audit_availability after insert or update or delete on public.availability for each row execute function public.audit_change();
create trigger audit_staff after insert or update or delete on public.staff for each row execute function public.audit_change();
create trigger audit_activities after insert or update or delete on public.activities for each row execute function public.audit_change();
