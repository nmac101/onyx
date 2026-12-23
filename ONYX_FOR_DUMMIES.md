# 📘 Onyx for Dummies

Onyx is our robot helper. 🤖
You type a short message that starts with `%`, and Onyx does the job for you.

---

## ⭐ The one big rule: use `%a`

`%a` is the **magic button**. Use it almost every time.

Think of it like a **recipe card**. 🃏
Each card has a short name, like `s` for **spam**.
The card already knows:

- **what** to do (warn, timeout, kick or ban)
- **how long** (like 10 minutes)
- **why** (like "Spamming")

So you don't have to remember any of that. You just pick the card.

### Why is `%a` the best?

- ✅ Every mod gives the **same** punishment. Fair for everyone.
- ✅ Fewer typos.
- ✅ Onyx **remembers**. If someone does the same bad thing again, Onyx makes the punishment bigger all by itself.
  *First time: short timeout → next time: longer timeout → after that: ban.*

### How to use it

| You want to… | Type this |
|---|---|
| Punish someone | `%a @user s` |
| Punish someone by **replying** to their bad message | `%a s` |
| Add a little note | `%a @user s they did it 3 times` |
| Do it even faster | `%as @user` (same as `%a s @user`) |
| See all the recipe cards | `%a @user ?` |

> 💡 `@user` and the card name can go in any order. Onyx figures it out.

---

## 🧰 The other buttons

You can point at someone in **3 ways**: `@user`, their **ID number**, or by **replying** to their message.

| Command | What it does | Like… |
|---|---|---|
| `%w @user why` | **Warn.** Onyx tells them off in a DM. | A yellow card 🟨 |
| `%t @user 10m why` | **Timeout.** They can't talk for a while. | Sitting in the naughty corner 🪑 |
| `%k @user why` | **Kick.** Out of the server (they can come back). | Sent out of the room 🚪 |
| `%b @user why` | **Ban.** Out, and they can't come back. | Locked out 🔒 |
| `%b @user 7d why` | **Ban for a while.** They can come back after 7 days. | Locked out for a week ⏳ |
| `%ub @user why` | **Unban.** Lets them come back. | Unlocking the door 🔓 |

### ⏰ Time words for `%t`

- `s` = seconds, `m` = minutes, `h` = hours, `d` = days, `w` = weeks
- Example: `10m` = 10 minutes, `2h` = 2 hours, `1h30m` = 1 and a half hours
- No time? Onyx picks **10 minutes**.

### 🧹 Cleaning and tools

| Command | What it does |
|---|---|
| `%p 20` | Deletes the last **20** messages here. 🧽 |
| `%p 20 @user` | Deletes only **that person's** messages. |
| `%p 20 links` | Deletes only messages with **links**. Also `files`, or a text in quotes: `%p 20 "free nitro"`. |
| `%pause` | **Pause** this channel. Normal members can't talk. Type it again to un-pause. ⏸️ |
| `%pause 10m` | Pause, and un-pause **by itself** after 10 minutes. Works for `%pause! confirm 10m` too. ⏲️ |
| `%remind 2h check the appeal` | Onyx **reminds you** here later. `%remind` lists yours. ⏰ |
| `%pause! confirm` | Pause **every** channel. Type it again to un-pause them all. 🛑 |
| `%s 10s` | **Slowmode**: people must wait 10 seconds between messages here. Add a `#channel` to do another channel; `%s off` stops it. 🐢 |
| `%s! 30s` | Slowmode in **every** channel everyone can see (`%s! off` to stop). |
| `%u` | **Oops button.** Undoes your last action. Press again for the one before. ↩️ |
| `%r @user` | Shows that person's **roles**. `%r trusted` shows info on a role, `%r` alone lists every role. 🎭 |
| `%ra @user trusted` / `%rr @user trusted` | **Gives** / **takes** a role (also `%r a`, `%r r`, `%role add`, `%role remove`). |
| `%ra @user trusted 7d` | Gives a role **for a while**. Onyx takes it back after 7 days. |
| `%members trusted` | Lists **who has** a role. 👥 |
| `%u @user` | Takes back the **newest** note, warning, timeout, ban, unban or role change on that person, whichever mod did it. Nothing to take back? It just lifts their timeout or ban. |
| `%u @user 2 4` | Takes back **those** warnings (the numbers `%l` shows), and any automatic timeout or ban they caused. |
| `%n @user note` | A **secret note** about someone. Only mods can see it. The person is never told. 🤫 |
| `%l @user` | Shows someone's **history**: warnings and notes. 📜 |
| `%report why` | **Any member** can reply to a bad message with this. Staff get told, quietly. 🚩 |
| `%help` | Shows every command. ❓ |
| 🎫 / `%tcc` / `%tcn` | Click 🎫 on a ticket panel to open a **support ticket** (anyone can, even with no role; send a panel from the website: Settings › Tickets). Inside it, `%tcc` closes it as solved and `%tcn` as not planned (also `%ticket close completed` / `%ticket close notplanned`); the person who opened it is told by DM, with the reason if you add one (`%tcc fixed, thank you`), and also when it closes by itself. The opener can also just type `%tc` (`%ticket close`). Staff with Moderate Members can open one with `%to` (or `%ticket open`). |

> 🔗 Do several at once: `%w @user spam && %t @user 1h spam` (`&&` = only if the first worked, `||` = only if it failed, `;` or `&` = always).
>
> 🤫 Add `-s` to a command (`%b @user spam -s`) and the bot says **nothing**: no message, no DM. It still does it.
>
> ✏️ Made a typo and got an error? Just **edit** your message. The bot redoes it and fixes its reply.
>
> ⚠️ `%u` **can't** undo a kick or a message delete. Think before you kick!
>
> ⚠️ `%l` shows the **secret notes**, so only use it in a **staff channel**.

---

## 🆘 What do I do when…

### 🥫 Someone is spamming
1. Reply to their message with `%a s`
2. Clean up with `%p 20 @user`

### 🌪️ Lots of bad people join at once (a raid)
1. Type `%pause! confirm` to pause **everything**
2. Use `%a` on each bad person
3. Type `%pause! confirm` again to open things back up

### 😬 I punished the wrong person
- Type `%u`. Done!

### 🤔 I forgot the recipe cards
- Type `%a @user ?`

### 🆕 I want a new recipe card
- Ask an **admin**. Only admins can make new ones.

---

## 🧠 Good to know

- Onyx **deletes your command** after it works, so the chat stays clean. That's normal!
- Kicks and bans also **delete that person's messages** from the last 2 hours.
- Warning someone by **replying** also deletes the message you replied to.
- You **can't** punish yourself, or anyone with a role **as high as or higher** than yours.

---

## 🏁 Remember

# When in doubt, `%a` it out! 🎯
