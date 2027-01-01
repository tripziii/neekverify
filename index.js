
require("dotenv").config();

const express = require("express");
const crypto = require("crypto");
const Database = require("better-sqlite3");
const {
  Client,
  GatewayIntentBits,
  REST,
  Routes,
  SlashCommandBuilder,
  PermissionFlagsBits,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle
} = require("discord.js");

const app = express();
const db = new Database("members.db");

const {
  BOT_TOKEN,
  CLIENT_ID,
  CLIENT_SECRET,
  GUILD_ID,
  VERIFIED_ROLE_ID,
  REDIRECT_URI,
  ENCRYPTION_KEY
} = process.env;

if (
  !BOT_TOKEN || !CLIENT_ID || !CLIENT_SECRET ||
  !GUILD_ID || !VERIFIED_ROLE_ID || !REDIRECT_URI ||
  !ENCRYPTION_KEY || !/^[a-f0-9]{64}$/i.test(ENCRYPTION_KEY)
) {
  throw new Error("One or more required environment variables are missing.");
}

const key = Buffer.from(ENCRYPTION_KEY, "hex");

const client = new Client({
  intents: [GatewayIntentBits.Guilds]
});

db.exec(`
  CREATE TABLE IF NOT EXISTS members (
    user_id TEXT PRIMARY KEY,
    refresh_token TEXT NOT NULL,
    verified_at TEXT DEFAULT CURRENT_TIMESTAMP
  )
`);

const saveMember = db.prepare(`
  INSERT INTO members (user_id, refresh_token)
  VALUES (?, ?)
  ON CONFLICT(user_id)
  DO UPDATE SET refresh_token = excluded.refresh_token
`);

const getMembers = db.prepare("SELECT * FROM members");
const deleteMember = db.prepare(
  "DELETE FROM members WHERE user_id = ?"
);

const states = new Map();

function encrypt(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final()
  ]);

  return Buffer.concat([
    iv,
    cipher.getAuthTag(),
    encrypted
  ]).toString("hex");
}

function decrypt(value) {
  const data = Buffer.from(value, "hex");
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    data.subarray(0, 12)
  );

  decipher.setAuthTag(data.subarray(12, 28));

  return Buffer.concat([
    decipher.update(data.subarray(28)),
    decipher.final()
  ]).toString("utf8");
}

async function discordRequest(url, options = {}) {
  const response = await fetch(url, options);
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      `Discord API error ${response.status}: ${JSON.stringify(data)}`
    );
  }

  return data;
}

async function exchangeCode(code) {
  const body = new URLSearchParams({
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT_URI
  });

  return discordRequest(
    "https://discord.com/api/v10/oauth2/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body
    }
  );
}

async function refreshToken(token) {
  const body = new URLSearchParams({
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
    grant_type: "refresh_token",
    refresh_token: token
  });

  return discordRequest(
    "https://discord.com/api/v10/oauth2/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body
    }
  );
}

async function getDiscordUser(token) {
  return discordRequest(
    "https://discord.com/api/v10/users/@me",
    {
      headers: {
        Authorization: `Bearer ${token}`
      }
    }
  );
}

async function pullMember(userId, accessToken) {
  const guild = await client.guilds.fetch(GUILD_ID);

  await discordRequest(
    `https://discord.com/api/v10/guilds/${GUILD_ID}/members/${userId}`,
    {
      method: "PUT",
      headers: {
        Authorization: `Bot ${BOT_TOKEN}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        access_token: accessToken,
        roles: [VERIFIED_ROLE_ID]
      })
    }
  );

  const member = await guild.members.fetch(userId);

  if (!member.roles.cache.has(VERIFIED_ROLE_ID)) {
    await member.roles.add(VERIFIED_ROLE_ID);
  }
}

function verificationURL(state) {
  const url = new URL(
    "https://discord.com/oauth2/authorize"
  );

  url.searchParams.set("client_id", CLIENT_ID);
  url.searchParams.set("redirect_uri", REDIRECT_URI);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "identify guilds.join");
  url.searchParams.set("state", state);
  url.searchParams.set("prompt", "consent");

  return url.toString();
}

app.get("/", (req, res) => {
  res.send("NeekVerify is online!");
});

app.get("/callback", async (req, res) => {
  try {
    const { code, state } = req.query;
    const created = states.get(state);

    if (
      !code ||
      !state ||
      !created ||
      Date.now() - created > 600000
    ) {
      states.delete(state);
      return res.status(400).send(
        "Verification link expired. Please try again."
      );
    }

    states.delete(state);

    const tokens = await exchangeCode(code);

    if (!tokens.refresh_token) {
      throw new Error("No refresh token received.");
    }

    const user = await getDiscordUser(tokens.access_token);

    await pullMember(user.id, tokens.access_token);

    saveMember.run(
      user.id,
      encrypt(tokens.refresh_token)
    );

    res.send(`
      <h1>Verification successful!</h1>
      <p>Welcome! Your verified role has been assigned.</p>
      <p>You can close this page now.</p>
    `);

  } catch (error) {
    console.error("Verification error:", error.message);
    res.status(500).send(
      "Verification failed. Please contact an administrator."
    );
  }
});

const commands = [
  new SlashCommandBuilder()
    .setName("verify")
    .setDescription("Verify your Discord account"),

  new SlashCommandBuilder()
    .setName("pullmembers")
    .setDescription("Rejoin previously verified members")
    .setDefaultMemberPermissions(
      PermissionFlagsBits.Administrator
    ),

  new SlashCommandBuilder()
    .setName("verified")
    .setDescription("Count saved verified members")
    .setDefaultMemberPermissions(
      PermissionFlagsBits.Administrator
    )
];

async function registerCommands() {
  const rest = new REST({ version: "10" }).setToken(BOT_TOKEN);

  await rest.put(
    Routes.applicationGuildCommands(CLIENT_ID, GUILD_ID),
    { body: commands.map(command => command.toJSON()) }
  );

  console.log("Commands registered!");
}

client.on("interactionCreate", async interaction => {
  if (!interaction.isChatInputCommand()) return;

  if (interaction.commandName === "verify") {
    const state = crypto.randomBytes(32).toString("hex");

    states.set(state, Date.now());

    const button = new ButtonBuilder()
      .setLabel("Verify with Discord")
      .setStyle(ButtonStyle.Link)
      .setURL(verificationURL(state));

    const row = new ActionRowBuilder().addComponents(button);

    return interaction.reply({
      content: "Click below to verify your account!",
      components: [row],
      ephemeral: true
    });
  }

  if (
    !interaction.memberPermissions?.has(
      PermissionFlagsBits.Administrator
    )
  ) {
    return interaction.reply({
      content: "Administrator permission required.",
      ephemeral: true
    });
  }

  if (interaction.commandName === "verified") {
    return interaction.reply({
      content: `Saved verified members: **${getMembers.all().length}**`,
      ephemeral: true
    });
  }

  if (interaction.commandName === "pullmembers") {
    await interaction.deferReply({ ephemeral: true });

    const members = getMembers.all();
    let successful = 0;
    let failed = 0;

    for (const member of members) {
      try {
        const tokens = await refreshToken(
          decrypt(member.refresh_token)
        );

        await pullMember(member.user_id, tokens.access_token);

        if (tokens.refresh_token) {
          saveMember.run(
            member.user_id,
            encrypt(tokens.refresh_token)
          );
        }

        successful++;
      } catch (error) {
        console.error(
          `Failed to rejoin ${member.user_id}:`,
          error.message
        );
        failed++;
      }
    }

    await interaction.editReply(
      `**NeekVerify Pull Results**\n\n` +
      `Successfully pulled: **${successful}**\n` +
      `Failed: **${failed}**\n` +
      `Total saved: **${members.length}**`
    );
  }
});

client.once("ready", async () => {
  console.log(`NeekVerify online as ${client.user.tag}`);

  try {
    await registerCommands();
  } catch (error) {
    console.error("Command registration failed:", error);
  }
});

app.listen(process.env.PORT || 3000, "0.0.0.0", () => {
  console.log("NeekVerify website online!");
});

client.login(BOT_TOKEN);
