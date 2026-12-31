<!-- group: User manual -->
<!-- screen: account.html -->
# Profile

Your own account: change your password, protect it with a code on your phone, see what you are allowed to do, and create keys for programs that work in your name.

> **Where to find it:** your name, top right › **Profile**.  
> **Who can use it:** everybody, for their own account.

![The profile page](../static/manual/profile.webp)

1. **Change my password.**
2. **My permissions.** What your account may do. If a button is missing somewhere, the reason is here.
3. **Two-factor authentication.** A code on your phone, besides the password.
4. **My API tokens.** Keys for scripts and other programs.

## Change your password

1. Write your current password and the new one. The rules are written under the box.
2. If somebody may know the old one, tick **Also revoke my API keys**.
3. Click **Change**. You are signed out everywhere and sign in again.

If you sign in with the password of your company, it is changed there and not here.

## Turn on the code of your phone (recommended)

1. Click **Set up two-factor authentication**.
2. Open an authenticator app on your phone and scan the square.
3. Write the six digits of the app and click **Turn on**.

From then on, FORGE asks for a code after your password.

## Create a key for a program

1. Write a name that says what it is for, and how many days it lasts.
2. Tick **write scope** only if the program must change things. Without it, it can only read.
3. Click **Create** and copy the key now. **FORGE shows it only once.**

When you no longer need it, click **Revoke**.
