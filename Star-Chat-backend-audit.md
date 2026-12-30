# Star Chat: live Supabase security audit

Date: 30 December 2026. Read-only: catalog queries, totals, Edge Function source, Supabase advisors and docs. Nothing was changed. No secret values or message contents were read.

**Method limit:** findings come from reading rules and code. No attack was run against your project and no test account was used. "Working" means correctly configured, not penetration tested. Dashboard-only settings (CAPTCHA, rate limits, SMS provider, Realtime public access, backups) were not visible, except where the advisor reports them.

## 1. Status of fixes 1-4

| Fix | Live status | Evidence |
|---|---|---|
| 1. Star AI chat cleared on logout | Cannot be judged from the backend. Not fixed in the ZIP (app.js). | star-assistant stores no chat history, so this is a client-only fix |
| 2. Private stories for approved followers only | **Not fixed** | `stories_read` never checks `is_private` |
| 3. Private Realtime channels | **Not fixed** | `realtime.messages` has RLS on and 0 policies; app uses public channels |
| 4. Verified phone numbers | **Not fixed** | 11 of 11 phone accounts were marked confirmed within 2 seconds of creation |

## 2. Confirmed vulnerabilities and risks

| ID | Priority | Finding | Table / policy / object |
|---|---|---|---|
| C1 | Critical | Call, typing and presence channels are public. Anyone with the app's public key who knows a user ID can listen for call setup (including IP details) or send fake call signals. | Topics `calls:<uid>`, `conv-<id>`, `presence:online`; no policy on `realtime.messages` |
| C2 | Critical | Phone ownership is never proven. Anyone can register another person's number, and "find by number" then shows the impostor. | `auth.users`; RPC `find_users_by_phones` |
| H1 | High | No two-factor factor is enrolled, including by the one staff account. The admin console enrols whoever signs in first, so a stolen password could be enough for owner access. | `admins`, `auth.mfa_factors`; admin/admin.js `gate()` |
| H2 | High | A private user's stories are visible to people they follow, without approval. | `stories` / `stories_read` |
| H3 | High | **New:** someone you blocked can still see your stories if a follow remains. The policy reads `blocks` under the viewer's own RLS, which hides rows where the viewer is the blocked one. | `stories` / `stories_read`; `blocks` / `blocks_read` |
| H4 | High | Chat photos, voice notes, stories and private-account media sit in a public bucket. Anyone with the link can open them, also after deletion. | bucket `media` |
| H5 | High | If a group's creator deletes their account, the group and all its messages are deleted. | `groups.created_by` cascade; `group_messages` |
| M1 | Medium | Any signed-in user can ask whether any two users have blocked each other. | function `blocked_between` |
| M2 | Medium | Approved followers cannot be removed. Blocking does not remove follows, so unblocking restores access. | `follows` / `follows_delete` |
| M3 | Medium | A blocked user can follow again by inserting directly. | `follows` / `follows_insert` |
| M4 | Medium | Post, channel-post and avatar paths can point to outside websites (viewer IP tracking). No current rows do this for posts or avatars. | `posts`, `channel_posts`, `profiles` |
| M5 | Medium | Who follows whom and who liked what is readable for private accounts. Likes can be added to posts you cannot see. | `follows_read`, `likes_read`, `likes_insert` |
| M6 | Medium | A channel admin can add any user without consent, including someone who blocked them or a banned user. | function `add_channel_members` |
| M7 | Medium | Number lookup is limited to 300 per account per day, but accounts are free to create. `find_by_phone` is on by default. | `phone_lookups`, `profiles.find_by_phone` |
| M8 | Medium | Web deletion requests are not shown by any admin function. Anyone can file one for someone else. | `deletion_requests` / `deletion_requests_insert` |
| M9 | Medium | Star can fall back to a keyless third party (Pollinations) with the user's messages. | Edge Function `star-assistant` |
| M10 | Medium | Leaked-password protection is off. | Auth setting |
| M11 | Medium | The backend cannot be rebuilt from migrations (section 6). | schema history |
| L1 | Low | `anon` and `authenticated` hold broad table grants, including TRUNCATE, which RLS does not cover. The normal REST API does not offer TRUNCATE. New objects get the same grants by default. | most `public` tables |
| L2 | Low | Clients can set `created_at`, e.g. a future date keeps a story from expiring. | `stories`, `posts`, `messages`, `group_messages` |
| L3 | Low | A channel owner can edit the subscriber count. | `channels` / `channels_update` |
| L4 | Low | Reaction delete events are not filtered by RLS (they carry thread, message ID and user ID). | `message_reactions` publication |
| L5 | Low | Music search has no rate limit. Unused ad tables still accept writes. | `music-search`; `ads` / `ads_insert` |

Functional bug found on the way: group photo change fails because `authenticated` may update only `groups.name`.

## 3. Existing protections that are working

- RLS is enabled on all 29 `public` tables. `post_feed` is `security_invoker`.
- `admin_audit`, `admins`, `app_secrets` have no client grants and no policies. `assistant_usage` likewise.
- `profiles`: clients can update only `name`, `bio`, `avatar_url`; `banned`, `stars`, `handle`, `is_private` cannot be written directly.
- Direct messages: `conv_read`, `msg_read`, `msg_insert` limit access to the two participants and respect blocks and bans.
- Groups: `groups_read`, `gm_read`, `gmsg_read`, `gmsg_insert` require membership; clients cannot insert members or change roles directly.
- Private posts and reels: `posts_read` uses `can_view_author`; `comments_read` follows post visibility.
- `media_upload_own`, `media_delete_own` confine writes to the user's own folder. There is no list or overwrite policy.
- All SECURITY DEFINER functions set `search_path`. None is executable by `anon`. `public` does not allow object creation by clients.
- All admin data functions check a staff role, which requires a two-factor session (`aal2`).
- `star-assistant`, `music-search`, `delete-account` require a JWT and also check the user. The Star daily limit (150) is callable by `service_role` only.

The advisor's "SECURITY DEFINER executable" warnings are mostly intended RPCs; `blocked_between` (M1) and `add_channel_members` (M6) need changes. "RLS enabled, no policy" on the five internal tables is intended.

## 4. Policy inventory: missing or incorrect

| Table | Policy | Problem |
|---|---|---|
| `realtime.messages` | none exist | C1 |
| `stories` | `stories_read` | H2, H3 |
| `stories` | `stories_insert` | `created_at` unchecked (L2) |
| `follows` | `follows_delete`, `follows_insert`, `follows_read` | M2, M3, M5 |
| `likes` | `likes_insert`, `likes_read` | M5 |
| `storage.objects` | no SELECT policy | needed for signed URLs and for the app to delete files (H4) |
| `channels` | `channels_update` | all columns writable (L3) |
| `group_members` | `gm_delete` | no admin succession when the last admin leaves |

## 5. Edge Functions

| Function | Authentication | Notes |
|---|---|---|
| `star-assistant` v15 | JWT + `getUser` | Logic reads the same as the ZIP copy; header comments differ. M9. Fallbacks ignore photos. |
| `music-search` v1 | JWT + `getUser` | Not in the ZIP. No rate limit. |
| `delete-account` v5 | JWT + `getUser` | Removes at most 1,000 files and ignores storage errors. No re-entry of password. |

## 6. Migration consistency

Live history has 11 entries, the last being `deletion_requests` (8 December). Channels, find-by-number, private accounts, follow requests, saves, reactions and message deletion have **no migration entry**, so they were applied by direct SQL. The ZIP has 7 files, several of them comments only.

Fix (read-only for the database): `supabase db dump --schema public -f schema.sql`, plus a separate dump of the storage policies, and download `music-search`. Commit these as the baseline.

## 7. Recommended SQL (NOT executed on your project)

All blocks ran without errors on a throwaway local Postgres 16 with simplified stand-in tables. There, the old story rule showed H2 and H3, and the new rule blocked both. The other blocks were not behaviour-tested, and nothing was tested on Supabase.

Apply one block at a time, on a development branch or copy first, after a backup.

### C1 Realtime (needs app changes and one setting)
App must: use `private: true`; rename thread topics to `dm-<id>` / `grp-<id>` (today `conv-<id>` collides between a DM and a group with the same number); send call signals through the RPC below. Then turn off "Allow public access" in Realtime settings. Turning it off before the app update breaks live chat and calls.

```sql
create policy rt_calls_receive on realtime.messages for select to authenticated
using (extension = 'broadcast' and (select realtime.topic()) = 'calls:' || (select auth.uid())::text);

create function public.send_call_signal(target uuid, sig jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid();
begin
  if me is null or public.is_banned() or public.blocked_between(me, target)
     or not exists (select 1 from public.conversations
                    where user_a = least(me, target) and user_b = greatest(me, target))
     or pg_column_size(sig) > 32000 then
    raise exception 'Not allowed';
  end if;
  perform realtime.send(sig || jsonb_build_object('from', me), 'sig', 'calls:' || target::text, true);
end $$;
revoke execute on function public.send_call_signal(uuid, jsonb) from public, anon;
grant execute on function public.send_call_signal(uuid, jsonb) to authenticated;

create function public.can_join_topic(t text) returns boolean
language sql stable security invoker set search_path = public as $$
  select case
    when t ~ '^dm-[0-9]+$' then exists (select 1 from conversations c where c.id = substr(t,4)::bigint
         and auth.uid() in (c.user_a, c.user_b) and not blocked_between(c.user_a, c.user_b))
    when t ~ '^grp-[0-9]+$' then is_group_member(substr(t,5)::bigint)
    when t ~ '^chp[0-9]+$' then is_channel_public(substr(t,4)::bigint) or is_channel_member(substr(t,4)::bigint)
    else false end
$$;

create policy rt_thread_read on realtime.messages for select to authenticated
using (public.can_join_topic((select realtime.topic())));
create policy rt_dm_typing_send on realtime.messages for insert to authenticated
with check (extension = 'broadcast' and (select realtime.topic()) like 'dm-%'
            and public.can_join_topic((select realtime.topic())));

-- Presence: blocks outsiders, but every signed-in user can still see who is online.
create policy rt_presence_read on realtime.messages for select to authenticated
using (extension = 'presence' and (select realtime.topic()) = 'presence:online');
create policy rt_presence_track on realtime.messages for insert to authenticated
with check (extension = 'presence' and (select realtime.topic()) = 'presence:online');
```
Limit: presence keys are chosen by the client, so online status can still be faked by a signed-in user.

### C2 Phone ownership
The real fix is a setting: an SMS provider with phone confirmation on, plus CAPTCHA. Existing accounts must re-verify. Until then, this hides unverified accounts from number search (which disables that feature for now):

```sql
alter table public.profiles add column phone_verified boolean not null default false;
-- then recreate find_users_by_phones with this extra condition:
--   and pr.phone_verified
```

### H1 Admin two-factor
No SQL. The owner should change the password and enrol two-factor now, then check that only their own factor exists.

### H2, H3 Stories
```sql
alter policy stories_read on public.stories using (
  author = (select auth.uid())
  or (not hidden
      and created_at > now() - interval '24 hours'
      and not public.blocked_between((select auth.uid()), author)
      and public.can_view_author(author)
      and exists (select 1 from public.follows f
        where (f.follower = (select auth.uid()) and f.followee = stories.author)
           or (f.follower = stories.author and f.followee = (select auth.uid())))));
```

### H4 Private media (needs app changes and moving old files)
```sql
insert into storage.buckets (id, name, public, file_size_limit)
values ('private-media', 'private-media', false, 52428800);
create policy pm_upload on storage.objects for insert to authenticated
with check (bucket_id = 'private-media' and (storage.foldername(name))[1] = auth.uid()::text);
create policy pm_read on storage.objects for select to authenticated using (
  bucket_id = 'private-media' and (
    (storage.foldername(name))[1] = auth.uid()::text
    or exists (select 1 from public.messages m where m.media_path = objects.name and not m.deleted)
    or exists (select 1 from public.group_messages g where g.media_path = objects.name and not g.deleted)
    or exists (select 1 from public.stories s where s.media_path = objects.name or s.song_path = objects.name)));
create policy pm_delete on storage.objects for delete to authenticated
using (bucket_id = 'private-media' and (storage.foldername(name))[1] = auth.uid()::text);
```
Add a MIME type list to match `media`. Private-account posts need the same treatment. Signed links keep working until they expire.

### H5 Group ownership
```sql
alter table public.groups alter column created_by drop not null;
alter table public.groups drop constraint groups_created_by_fkey;  -- confirm name first
alter table public.groups add constraint groups_created_by_fkey
  foreign key (created_by) references public.profiles(id) on delete set null;

create function public.group_keep_admin() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from public.groups where id = old.group_id)
     and not exists (select 1 from public.group_members where group_id = old.group_id and role = 'admin') then
    update public.group_members set role = 'admin'
    where group_id = old.group_id and user_id = (select user_id from public.group_members
      where group_id = old.group_id order by joined_at limit 1);
  end if;
  return null;
end $$;
revoke execute on function public.group_keep_admin() from public, anon, authenticated;
create trigger group_keep_admin after delete on public.group_members
  for each row execute function public.group_keep_admin();

-- group photo bug
grant update (avatar_path) on public.groups to authenticated;
```

### M1, M2, M3 Blocks and followers
```sql
create or replace function public.blocked_between(a uuid, b uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select auth.uid() in (a, b) and exists (select 1 from public.blocks
    where (blocker = a and blocked = b) or (blocker = b and blocked = a));
$$;

alter policy follows_delete on public.follows using (follower = auth.uid() or followee = auth.uid());
alter policy follows_insert on public.follows with check (
  follower = auth.uid() and not public.is_private_account(followee)
  and not public.blocked_between(auth.uid(), followee));

create function public.on_block_cleanup() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  delete from public.follows where (follower, followee) in ((new.blocker, new.blocked), (new.blocked, new.blocker));
  delete from public.follow_requests where (requester, target) in ((new.blocker, new.blocked), (new.blocked, new.blocker));
  return new;
end $$;
revoke execute on function public.on_block_cleanup() from public, anon, authenticated;
create trigger on_block_cleanup after insert on public.blocks
  for each row execute function public.on_block_cleanup();
```
The app also needs a "Remove follower" button.

### M4 Media paths
```sql
alter table public.posts add constraint posts_media_own check (media_path is null or
  media_path ~ ('^' || author || '/[A-Za-z0-9._-]+(\|' || author || '/[A-Za-z0-9._-]+)*$')) not valid;
alter table public.channel_posts add constraint channel_posts_media_own check (media_path is null or
  media_path ~ ('^' || author || '/[A-Za-z0-9._-]+(\|' || author || '/[A-Za-z0-9._-]+)*$')) not valid;
alter table public.profiles add constraint profiles_avatar_own check (avatar_url is null or
  avatar_url ~ ('^' || id || '/[A-Za-z0-9._-]+$')) not valid;
```

### M5 Likes and follower lists
```sql
alter policy likes_insert on public.likes with check (user_id = auth.uid() and not public.is_banned()
  and exists (select 1 from public.posts p where p.id = post_id));
alter policy likes_read on public.likes using (user_id = auth.uid()
  or exists (select 1 from public.posts p where p.id = post_id));
-- Side effect: follower counts on private profiles will show 0 until a count function is added.
alter policy follows_read on public.follows using (auth.uid() in (follower, followee)
  or (public.can_view_author(follower) and public.can_view_author(followee)));
```

### M6 Channel members
```sql
create or replace function public.add_channel_members(cid bigint, members uuid[]) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_channel_admin(cid) or public.is_banned() then raise exception 'Not allowed'; end if;
  if coalesce(array_length(members, 1), 0) > 50 then raise exception 'Too many at once'; end if;
  insert into public.channel_members (channel_id, user_id)
  select cid, p.id from public.profiles p
  where p.id = any(members) and not p.banned and not public.blocked_between(auth.uid(), p.id)
    and exists (select 1 from public.follows f where f.follower = p.id and f.followee = auth.uid())
  on conflict do nothing;
end $$;
```
This allows adding only your own followers; confirm that is the behaviour you want.

### M8 Deletion requests
```sql
create function public.admin_list_deletion_requests() returns jsonb
language plpgsql stable security definer set search_path = public as $$
begin
  perform public._require('admin');
  return (select coalesce(jsonb_agg(to_jsonb(d) order by d.created_at), '[]'::jsonb)
          from public.deletion_requests d where d.status = 'new');
end $$;
revoke execute on function public.admin_list_deletion_requests() from public, anon;
grant execute on function public.admin_list_deletion_requests() to authenticated;
```
Verify identity before deleting anything.

### L1, L3 Grants
```sql
revoke truncate, references, trigger on all tables in schema public from anon, authenticated;
revoke all on all tables in schema public from anon;
grant insert (contact, note) on public.deletion_requests to anon;  -- keeps the web form working
alter default privileges in schema public revoke all on tables from anon;
alter default privileges in schema public revoke execute on functions from anon;
revoke update on public.channels from authenticated;
grant update (name, description, avatar_path, is_public) on public.channels to authenticated;
```

### L2 Server timestamps
```sql
create function public.set_created_at() returns trigger language plpgsql set search_path = public as $$
begin new.created_at := now(); return new; end $$;
create trigger t_created before insert on public.stories for each row execute function public.set_created_at();
create trigger t_created before insert on public.posts for each row execute function public.set_created_at();
create trigger t_created before insert on public.messages for each row execute function public.set_created_at();
create trigger t_created before insert on public.group_messages for each row execute function public.set_created_at();
```

## 8. Suggested order
1. Today, no code: admin two-factor (H1), leaked-password protection (M10).
2. Database only: H2/H3, H5, M1-M3, M6.
3. With app changes: C1, C2, H4.
4. Then the rest, and export the baseline schema (best done before step 2).

**No changes will be made without explicit approval.**
