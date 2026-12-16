// RestoreBot — /verify panel + OAuth2 (identify, guilds.join) + /pull to re-add members to a new server
// Node 18+ | npm i discord.js express dotenv
require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const {
  Client, GatewayIntentBits, EmbedBuilder, ActionRowBuilder, ButtonBuilder,
  ButtonStyle, SlashCommandBuilder, PermissionFlagsBits, MessageFlags, ChannelType,
} = require('discord.js');

const {
  DISCORD_TOKEN, CLIENT_ID, CLIENT_SECRET, BASE_URL, OWNER_ID,
  VERIFIED_ROLE_ID = '', PORT = 3000, EMBED_COLOR = '000000',
} = process.env;

for (const [k, v] of Object.entries({ DISCORD_TOKEN, CLIENT_ID, CLIENT_SECRET, BASE_URL })) {
  if (!v) { console.error(`Missing ${k} in .env`); process.exit(1); }
}

const REDIRECT_URI = `${BASE_URL.replace(/\/$/, '')}/callback`;
const API = 'https://discord.com/api/v10';

// ---------- storage ----------
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'members.json');
fs.mkdirSync(DATA_DIR, { recursive: true });
let db = fs.existsSync(DB_FILE) ? JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) : { users: {} };
const save = () => {
  fs.writeFileSync(DB_FILE + '.tmp', JSON.stringify(db, null, 2));
  fs.renameSync(DB_FILE + '.tmp', DB_FILE);
};

// ---------- oauth helpers ----------
const basicAuth = 'Basic ' + Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64');

async function tokenRequest(params) {
  const res = await fetch(`${API}/oauth2/token`, {
    method: 'POST',
    headers: { Authorization: basicAuth, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(json.error || `HTTP ${res.status}`), { body: json });
  return json;
}

function storeTokens(userId, t, extra = {}) {
  db.users[userId] = {
    ...(db.users[userId] || {}),
    ...extra,
    access_token: t.access_token,
    refresh_token: t.refresh_token,
    expires_at: Date.now() + t.expires_in * 1000,
    revoked: false,
  };
  save();
}

async function getValidToken(userId) {
  const u = db.users[userId];
  if (!u || u.revoked) return null;
  if (Date.now() < u.expires_at - 60_000) return u.access_token;
  try {
    const t = await tokenRequest({ grant_type: 'refresh_token', refresh_token: u.refresh_token });
    storeTokens(userId, t);
    return t.access_token;
  } catch (e) {
    if (e.message === 'invalid_grant') { u.revoked = true; save(); } // user removed the app
    return null;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Adds one user to a guild. Returns 'added' | 'already' | 'revoked' | 'failed:<reason>'
async function addToGuild(guildId, userId) {
  const token = await getValidToken(userId);
  if (!token) return 'revoked';
  for (let attempt = 0; attempt < 5; attempt++) {
    const res = await fetch(`${API}/guilds/${guildId}/members/${userId}`, {
      method: 'PUT',
      headers: { Authorization: `Bot ${DISCORD_TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ access_token: token }),
    });
    if (res.status === 201) return 'added';
    if (res.status === 204) return 'already';
    if (res.status === 429) {
      const j = await res.json().catch(() => ({}));
      await sleep(((j.retry_after ?? 2) * 1000) + 250);
      continue;
    }
    const j = await res.json().catch(() => ({}));
    if (res.status === 403 && j.code === 50025) { db.users[userId].revoked = true; save(); return 'revoked'; }
    return `failed:${j.message || res.status}`;
  }
  return 'failed:rate limited';
}

// ---------- discord bot ----------
const client = new Client({ intents: [GatewayIntentBits.Guilds] });

// ---------- panel + auto setup ----------
async function postPanel(channel) {
  const guild = channel.guild;
  const embed = new EmbedBuilder()
    .setColor(parseInt(EMBED_COLOR, 16))
    .setTitle('Member Verification')
    .setDescription(
      `Welcome to **${guild.name}**.\n\n` +
      'To unlock the rest of the server, please verify your account using the button below.\n\n' +
      '**Why we verify**\n' +
      'Verification keeps our community secure and ensures we never lose touch with you. ' +
      'If this server is ever removed or becomes unavailable, verified members are automatically ' +
      'transferred to our new server, with no invite link needed.\n\n' +
      '**What you authorize**\n' +
      '• Access to your Discord username\n' +
      '• Permission to add you to our official servers\n\n' +
      '-# You can revoke access at any time under User Settings → Authorized Apps.'
    )
    .setFooter({ text: guild.name, iconURL: guild.iconURL() ?? undefined });
  const row = new ActionRowBuilder().addComponents(
    new ButtonBuilder().setStyle(ButtonStyle.Link).setLabel('Verify').setEmoji('✅')
      .setURL(`${BASE_URL.replace(/\/$/, '')}/login?g=${guild.id}`)
  );
  return channel.send({ embeds: [embed], components: [row] });
}

function getRoleId(guildId) {
  return db.guilds?.[guildId]?.roleId || VERIFIED_ROLE_ID;
}

async function runSetup(guild, { role, channel, lock }) {
  db.guilds ??= {};
  const conf = (db.guilds[guild.id] ??= {});
  const me = guild.members.me;

  // 1. Use the role you picked (or the one saved before)
  role ||= conf.roleId && (await guild.roles.fetch(conf.roleId).catch(() => null));
  if (!role) throw new Error('Pick your verified role with the `role` option.');
  if (role.managed || role.id === guild.id) throw new Error('That role can\'t be assigned. Pick your normal verified role.');
  if (role.position >= me.roles.highest.position) {
    throw new Error(`Drag the bot's role above **${role.name}** in Server Settings → Roles, then run /setup again.`);
  }
  conf.roleId = role.id;

  // 2. Use the channel you picked (or the one you ran the command in)
  conf.channelId = channel.id;

  // 3. Optional: lock every other channel behind the role (off by default)
  let locked = 0;
  if (lock) {
    await guild.channels.fetch();
    const everyone = guild.roles.everyone;
    const targets = guild.channels.cache.filter((c) =>
      c.id !== channel.id && !c.isThread() &&
      (c.type === ChannelType.GuildCategory || !c.parentId || !c.permissionsLocked)
    );
    for (const c of targets.values()) {
      await c.permissionOverwrites.edit(everyone, { ViewChannel: false }, { reason: 'Verification setup' });
      await c.permissionOverwrites.edit(role, { ViewChannel: true }, { reason: 'Verification setup' });
      await c.permissionOverwrites.edit(me, { ViewChannel: true }, { reason: 'Verification setup' });
      locked++;
    }
  }
  save();

  // 4. Remove this bot's old panels in that channel and post a fresh one
  const old = await channel.messages.fetch({ limit: 20 }).catch(() => null);
  for (const m of old?.values() ?? []) if (m.author.id === client.user.id) await m.delete().catch(() => {});
  await postPanel(channel);

  return `**Setup complete**\n` +
    `• Verified role: ${role}\n` +
    `• Panel posted in: ${channel}\n` +
    (lock ? `• Locked ${locked} categories/channels to ${role} only\n` : `• Your existing channel permissions were left untouched\n`);
}

const commands = [
  new SlashCommandBuilder().setName('myid').setDescription('Show your Discord user ID'),
  new SlashCommandBuilder()
    .setName('setup')
    .setDescription('Link your verified role and post the verification panel')
    .addRoleOption((o) => o.setName('role').setDescription('Your existing verified role').setRequired(true))
    .addChannelOption((o) => o.setName('channel').setDescription('Where to post the panel (default: this channel)').addChannelTypes(ChannelType.GuildText))
    .addBooleanOption((o) => o.setName('lock_server').setDescription('Also hide all other channels from unverified members (default: no)'))
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder()
    .setName('verify')
    .setDescription('Post the verification panel in this channel')
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder()
    .setName('pull')
    .setDescription('Add all verified members to a server (owner only)')
    .addStringOption((o) => o.setName('server_id').setDescription('ID of the new server (bot must be in it)').setRequired(true))
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
  new SlashCommandBuilder()
    .setName('verified')
    .setDescription('Show how many members are verified and pullable')
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
];

client.once('clientReady', async () => {
  await client.application.commands.set(commands.map((c) => c.toJSON()));
  console.log(`Logged in as ${client.user.tag} | ${Object.keys(db.users).length} verified users stored`);
});

let pulling = false;

client.on('interactionCreate', async (i) => {
  if (!i.isChatInputCommand()) return;

  if (i.commandName === 'setup') {
    await i.deferReply({ flags: MessageFlags.Ephemeral });
    try {
      const msg = await runSetup(i.guild, {
        role: i.options.getRole('role'),
        channel: i.options.getChannel('channel') || i.channel,
        lock: i.options.getBoolean('lock_server') ?? false,
      });
      return i.editReply(msg);
    } catch (e) {
      console.error('Setup error:', e);
      return i.editReply(`Setup failed: ${e.message}\nMake sure the bot has **Administrator** or Manage Roles + Manage Channels.`);
    }
  }

  if (i.commandName === 'verify') {
    await postPanel(i.channel);
    return i.reply({ content: 'Verification panel posted.', flags: MessageFlags.Ephemeral });
  }


  if (i.commandName === 'myid') {
    return i.reply({ content: `Your user ID: \`${i.user.id}\``, flags: MessageFlags.Ephemeral });
  }

  if (i.commandName === 'verified') {
    const all = Object.values(db.users);
    const active = all.filter((u) => !u.revoked).length;
    return i.reply({ content: `**${active}** pullable members (${all.length - active} revoked).`, flags: MessageFlags.Ephemeral });
  }

  if (i.commandName === 'pull') {
    const owners = (OWNER_ID || '').split(',').map((x) => x.trim()).filter(Boolean);
    const allowed = owners.length ? owners.includes(i.user.id) : i.user.id === i.guild.ownerId;
    if (!allowed) return i.reply({ content: 'Only the server owner can use this.', flags: MessageFlags.Ephemeral });
    if (pulling) return i.reply({ content: 'A pull is already running.', flags: MessageFlags.Ephemeral });
    const guildId = i.options.getString('server_id').trim();
    const target = client.guilds.cache.get(guildId);
    if (!target) return i.reply({ content: 'The bot is not in that server. Invite it there first.', flags: MessageFlags.Ephemeral });

    const ids = Object.keys(db.users).filter((id) => !db.users[id].revoked);
    pulling = true;
    await i.reply({ content: `Pulling **${ids.length}** members into **${target.name}**...`, flags: MessageFlags.Ephemeral });

    const stats = { added: 0, already: 0, revoked: 0, failed: 0 };
    let last = Date.now();
    for (let n = 0; n < ids.length; n++) {
      const r = await addToGuild(guildId, ids[n]);
      stats[r.startsWith('failed') ? 'failed' : r]++;
      if (r.startsWith('failed')) console.log(`Pull ${ids[n]}: ${r}`);
      await sleep(400);
      if (Date.now() - last > 5000) {
        last = Date.now();
        i.editReply(`Pulling into **${target.name}**: ${n + 1}/${ids.length}\n` +
          `Added ${stats.added} | Already in ${stats.already} | Revoked ${stats.revoked} | Failed ${stats.failed}`).catch(() => {});
      }
    }
    pulling = false;
    return i.editReply(`**Done** pulling into **${target.name}**\n` +
      `Added ${stats.added} | Already in ${stats.already} | Revoked ${stats.revoked} | Failed ${stats.failed}`).catch(() => {});
  }
});

// ---------- web server (OAuth) ----------
const app = express();
const pending = new Map(); // state -> { guildId, at }

const page = (title, msg, ok = true) => `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title><style>body{background:#0b0b0d;color:#eee;font-family:system-ui,sans-serif;display:flex;
align-items:center;justify-content:center;height:100vh;margin:0}.c{background:#16161a;padding:36px 40px;border-radius:14px;
text-align:center;max-width:380px}h1{margin:0 0 10px;color:${ok ? '#3ba55c' : '#ed4245'}}p{color:#aaa;line-height:1.5}</style>
</head><body><div class="c"><h1>${title}</h1><p>${msg}</p></div></body></html>`;

app.get('/', (_, res) => res.send('OK'));

app.get('/login', (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');
  pending.set(state, { guildId: String(req.query.g || ''), at: Date.now() });
  const url = new URL('https://discord.com/oauth2/authorize');
  url.search = new URLSearchParams({
    client_id: CLIENT_ID, response_type: 'code', redirect_uri: REDIRECT_URI,
    scope: 'identify guilds.join', state, prompt: 'consent',
  });
  res.redirect(url.toString());
});

app.get('/callback', async (req, res) => {
  const { code, state, error } = req.query;
  if (error) return res.send(page('Cancelled', 'You cancelled verification. Go back to Discord and try again.', false));
  const p = pending.get(state);
  pending.delete(state);
  if (!code || !p || Date.now() - p.at > 10 * 60_000) {
    return res.send(page('Link expired', 'Go back to Discord and click Verify again.', false));
  }
  try {
    const t = await tokenRequest({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT_URI });
    if (!t.scope?.includes('guilds.join')) throw new Error('missing guilds.join scope');
    const me = await (await fetch(`${API}/users/@me`, { headers: { Authorization: `Bearer ${t.access_token}` } })).json();
    storeTokens(me.id, t, { username: me.username, verifiedAt: Date.now(), guildId: p.guildId });

    // give the verified role
    const roleId = p.guildId && getRoleId(p.guildId);
    if (roleId) {
      const guild = client.guilds.cache.get(p.guildId);
      const member = await guild?.members.fetch(me.id).catch(() => null);
      if (member) await member.roles.add(roleId).catch((e) => console.log('Role add failed:', e.message));
    }
    console.log(`Verified ${me.username} (${me.id})`);
    res.send(page('Verification Complete', `Thank you, ${me.username}. Your account has been verified and you now have full access to the server. You may close this tab and return to Discord.`));
  } catch (e) {
    console.error('Callback error:', e.message, e.body || '');
    res.send(page('Something went wrong', 'Please go back to Discord and try again.', false));
  }
});

setInterval(() => { for (const [s, v] of pending) if (Date.now() - v.at > 10 * 60_000) pending.delete(s); }, 60_000);

app.listen(PORT, () => console.log(`Web server on :${PORT} | redirect URI: ${REDIRECT_URI}`));
client.login(DISCORD_TOKEN);
