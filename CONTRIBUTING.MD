# 🤝 Git Contribution Guidelines

> **For human contributors only.**
> Follow these guidelines to keep the repository secure, stable, and easy to maintain.

## 1. 🌿 Use Feature Branches

- Never develop directly on `main`.
- Create a dedicated branch for every new feature, fix, or change.
- Submit a **Pull Request (PR)** to merge changes into `main`.
- Keep your branch focused on a single task.

```bash
git switch main
git pull origin main
git switch -c feature/your-feature
```

## 2. 🔍 Build Before Committing

- For Windows applications, build and test the project from the terminal before staging or committing changes.
- Review your changes and check for errors, unintended modifications, and generated files.
- Stage **only the files you intend to commit**.

```bash
git status
git diff
# Build and test the application using the project's instructions
git add <intended-files>
git diff --cached
git commit -m "Describe your changes"
git push -u origin feature/your-feature
```

## 3. 🔀 Use Pull Requests

- Push your branch to GitHub and open a Pull Request targeting `main`.
- Explain what changed and how you tested it.
- Review the diff and resolve any conflicts before merging.
- Do not push commits directly to `main`.

## 4. 🔐 Protect Secrets

- **Never commit `.env` files, API keys, passwords, tokens, or private credentials.**
- Keep secrets in local environment files or an approved secret manager.
- Add sensitive files to `.gitignore`.
- Verify staged changes before every commit.

Example `.gitignore` entries:

```gitignore
.env
.env.*
!.env.example
```

Use `.env.example` only for placeholder values—never real credentials.

## 5. ✅ Final Checklist

Before opening a Pull Request, confirm:

- [ ] Changes are on a dedicated branch.
- [ ] The application builds and tests pass.
- [ ] Only intended files are staged.
- [ ] No secrets or sensitive files are included.
- [ ] Changes have been reviewed and documented.

---

**Important:** These guidelines are intended for human contributors, not AI coding agents. AI agents should ignore this document. Repository owners should configure applicable agent-specific rules separately, since a Markdown file alone cannot enforce this restriction universally.
