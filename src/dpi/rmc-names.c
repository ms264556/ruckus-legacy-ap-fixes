// SPDX-License-Identifier: MIT
/*
 * rmc-names.c - a small table of applications by host name. The names and categories are those a SmartZone AP's engine
 * reports, so that the usage of both kinds of AP adds up. What is not in it is counted under its site's name, as there.
 */
#include <string.h>

#include "rmc-names.h"

#define VIDEO "Audio/Video"
#define WEB   "Web"
#define IM    "Instant Messaging"
#define GAMES "Game"

/* The most specific names of an application come before shorter ones of another. */
static const struct app apps[] = {
    /* calls */
    { "teams.microsoft.com", "ms_teams", IM, CALL },
    { "teams.live.com", "ms_teams", IM, CALL },
    { "teams.cloud.microsoft", "ms_teams", IM, CALL },
    { "skype.com", "skype", IM, CALL },
    { "zoom.us", "zoom", IM, CALL },
    { "zoom.com", "zoom", IM, CALL },
    { "webex.com", "webex", VIDEO, CALL },
    { "wbx2.com", "webex", VIDEO, CALL },
    { "whatsapp.net", "whatsapp", IM, CALL },
    { "whatsapp.com", "whatsapp", IM, CALL },
    { "facetime.apple.com", "facetime", VIDEO, CALL },
    { "meet.google.com", "gtalk", IM, CALL },
    { "hangouts.google.com", "gtalk", IM, CALL },
    { "gotomeeting.com", "gotomeeting", VIDEO, CALL },
    { "goto.com", "gotomeeting", VIDEO, CALL },
    { "discord.com", "discord", IM, CALL },
    { "discord.gg", "discord", IM, CALL },
    { "discord.media", "discord", IM, CALL },
    { "discordapp.com", "discord", IM, CALL },
    { "discordapp.net", "discord", IM, CALL },
    { "signal.org", "signal_private_messenger", IM, CALL },
    /* games */
    { "xboxlive.com", "xboxlive", GAMES, GAME },
    { "playfabapi.com", "xboxlive", GAMES, GAME },
    { "playstation.net", "psn", GAMES, GAME },
    { "steampowered.com", "steam", GAMES, GAME },
    { "steamcommunity.com", "steam", GAMES, GAME },
    { "steamcontent.com", "steam", GAMES, GAME },
    { "steamserver.net", "steam", GAMES, GAME },
    { "steamstatic.com", "steam", GAMES, GAME },
    { "fortnite.com", "fortnite", GAMES, GAME },
    { "ol.epicgames.com", "fortnite", GAMES, GAME },
    { "epicgames.com", "epicgames.com", GAMES, GAME },
    { "epicgames.dev", "epicgames.com", GAMES, GAME },
    { "minecraft.net", "minecraft", GAMES, GAME },
    { "minecraftservices.com", "minecraft", GAMES, GAME },
    { "mojang.com", "minecraft", GAMES, GAME },
    { "roblox.com", "roblox", GAMES, GAME },
    { "rbxcdn.com", "roblox", GAMES, GAME },
    { "nintendo.net", "nintendo.net", GAMES, GAME },
    { "riotgames.com", "riotgames.com", GAMES, GAME },
    { "leagueoflegends.com", "riotgames.com", GAMES, GAME },
    { "pvp.net", "riotgames.com", GAMES, GAME },
    { "battle.net", "battle.net", GAMES, GAME },
    { "blizzard.com", "battle.net", GAMES, GAME },
    { "ea.com", "ea.com", GAMES, GAME },
    { "supercell.com", "supercell.com", GAMES, GAME },
    /* video and music */
    { "youtube.com", "youtube", WEB, 0 },
    { "youtu.be", "youtube", WEB, 0 },
    { "ytimg.com", "youtube", WEB, 0 },
    { "googlevideo.com", "youtube", WEB, 0 },
    { "youtubei.googleapis.com", "youtube", WEB, 0 },
    { "netflix.com", "netflix", VIDEO, 0 },
    { "netflix.net", "netflix", VIDEO, 0 },
    { "nflxvideo.net", "netflix", VIDEO, 0 },
    { "nflximg.net", "netflix", VIDEO, 0 },
    { "nflxso.net", "netflix", VIDEO, 0 },
    { "nflxext.com", "netflix", VIDEO, 0 },
    { "disneyplus.com", "disney_plus", VIDEO, 0 },
    { "disney-plus.net", "disney_plus", VIDEO, 0 },
    { "dssott.com", "disney_plus", VIDEO, 0 },
    { "bamgrid.com", "disney_plus", VIDEO, 0 },
    { "hulu.com", "hulu", VIDEO, 0 },
    { "hulustream.com", "hulu", VIDEO, 0 },
    { "tv.apple.com", "apple_tv_plus", VIDEO, 0 },
    { "primevideo.com", "amazon_video", WEB, 0 },
    { "aiv-cdn.net", "amazon_video", WEB, 0 },
    { "amazonvideo.com", "amazon_video", WEB, 0 },
    { "twitch.tv", "twitch", WEB, 0 },
    { "ttvnw.net", "twitch", WEB, 0 },
    { "spotify.com", "spotify", VIDEO, 0 },
    { "scdn.co", "spotify", VIDEO, 0 },
    { "spotifycdn.com", "spotify", VIDEO, 0 },
    /* social */
    { "facebook.com", "facebook", WEB, 0 },
    { "facebook.net", "facebook", WEB, 0 },
    { "fbcdn.net", "fbcdn.net", WEB, 0 },
    { "messenger.com", "facebook", WEB, 0 },
    { "instagram.com", "instagram", WEB, 0 },
    { "cdninstagram.com", "instagram", WEB, 0 },
    { "tiktok.com", "tiktok", WEB, 0 },
    { "tiktokv.com", "tiktok", WEB, 0 },
    { "tiktokcdn.com", "tiktok", WEB, 0 },
    { "tiktokcdn-us.com", "tiktok", WEB, 0 },
    { "twitter.com", "twitter", WEB, 0 },
    { "twimg.com", "twitter", WEB, 0 },
    { "x.com", "twitter", WEB, 0 },
    { "snapchat.com", "snapchat", WEB, 0 },
    { "sc-cdn.net", "snapchat", WEB, 0 },
    { "reddit.com", "reddit", WEB, 0 },
    { "redd.it", "reddit", WEB, 0 },
    { "redditmedia.com", "reddit", WEB, 0 },
    { "pinterest.com", "pinterest", WEB, 0 },
    { "pinimg.com", "pinterest", WEB, 0 },
    { "linkedin.com", "linkedin", WEB, 0 },
    { "licdn.com", "linkedin", WEB, 0 },
    { "telegram.org", "telegram", IM, 0 },
    { "wikipedia.org", "wikipedia", WEB, 0 },
    { "wikimedia.org", "wikipedia", WEB, 0 },
};

/* host ends with suffix, at a label. */
static int is_under(const char *host, size_t n, const char *suffix)
{
    size_t m = strlen(suffix);
    return n >= m && !memcmp(host + n - m, suffix, m) && (n == m || host[n - m - 1] == '.');
}

const struct app *app_of_host(const char *host)
{
    size_t n = strlen(host);
    for (size_t i = 0; i < sizeof apps / sizeof *apps; i++)
        if (is_under(host, n, apps[i].suffix)) return &apps[i];
    return NULL;
}

/*
 * Calls and games mostly send to addresses no name was asked for. Media addresses and ports as their makers publish them;
 * net and bits 0 for any address.
 */
static const struct {
    unsigned net;
    int bits, udp, first, last;
    struct app app;
} servers[] = {
    { 0x34700000, 14, 1, 3478, 3481, { 0, "ms_teams", IM, CALL } },          /* 52.112.0.0/14 */
    { 0x347a0000, 15, 1, 3478, 3481, { 0, "ms_teams", IM, CALL } },          /* 52.122.0.0/15 */
    { 0x8efa5200, 24, 1, 3478, 3478, { 0, "gtalk", IM, CALL } },             /* 142.250.82.0/24, Google Meet */
    { 0x8efa5200, 24, 1, 19302, 19309, { 0, "gtalk", IM, CALL } },
    { 0, 0, 1, 8801, 8810, { 0, "zoom", IM, CALL } },
    { 0, 0, 1, 3074, 3074, { 0, "xboxlive", GAMES, GAME } },
    { 0, 0, 1, 27015, 27050, { 0, "steam", GAMES, GAME } },
    { 0, 0, 1, 19132, 19133, { 0, "minecraft", GAMES, GAME } },
    { 0, 0, 0, 25565, 25565, { 0, "minecraft", GAMES, GAME } },
    { 0, 0, 1, 3478, 3481, { 0, "stun", "Network Service", CALL } },
    { 0, 0, 1, 53, 53, { 0, "dns", "Network Service", 0 } },
    { 0, 0, 0, 53, 53, { 0, "dns", "Network Service", 0 } },
    { 0, 0, 1, 123, 123, { 0, "ntp", "Network Service", 0 } },
};

const struct app *app_of_server(const unsigned char ip[16], int udp, int port)
{
    unsigned v4 = (unsigned)ip[12] << 24 | (unsigned)ip[13] << 16 | (unsigned)ip[14] << 8 | ip[15];
    int is_v4 = ip[10] == 0xff && ip[11] == 0xff && !ip[0];
    for (size_t i = 0; i < sizeof servers / sizeof *servers; i++) {
        if (servers[i].udp != udp || port < servers[i].first || port > servers[i].last) continue;
        if (servers[i].bits && (!is_v4 || (v4 ^ servers[i].net) >> (32 - servers[i].bits))) continue;
        return &servers[i].app;
    }
    return NULL;
}

const char *site_of_host(const char *host)
{
    const char *dot[3] = { NULL, NULL, NULL };       /* the last three dots, the last first */
    for (const char *p = host; *p; p++)
        if (*p == '.') { dot[2] = dot[1]; dot[1] = dot[0]; dot[0] = p; }
    if (!dot[1]) return host;
    /* co.nz, com.au: a country's two letters after a short label. */
    int short_second = strlen(dot[0] + 1) == 2 && dot[0] - dot[1] - 1 <= 3;
    if (!short_second) return dot[1] + 1;
    return dot[2] ? dot[2] + 1 : host;
}
