# Detection of DNS Tunnels in Network Traffic

A minor project focused on collecting DNS traffic, analyzing suspicious DNS patterns, and documenting a repeatable workflow for DNS-tunneling detection.

## Project Goal

This repository is a practical documentation-and-research workspace for:
- collecting benign and tunneling DNS traffic,
- documenting the data collection process,
- maintaining a clean GitHub workflow for collaboration,
- and keeping the project organized for future analysis and extension.

## Repository Structure

- `README.md` — overview, setup, and efficient Git workflow
- `DATA_COLLECTION.md` — step-by-step traffic capture instructions
- `.gitignore` — ignores large packet captures and local environment artifacts
- `push-changes.sh` — optional helper script for a simple push workflow

## Quick Start

```bash
git clone https://github.com/yahiko-leader/Detection-Of-Dns-Tunnels-in-Network-Traffic-Minor-Project-.git
cd Detection-Of-Dns-Tunnels-in-Network-Traffic-Minor-Project-
```

## Recommended Git Workflow

Use this workflow for a clean, efficient, and low-risk development cycle.

### 1. Pull the latest `main` branch

```bash
git fetch origin
git switch main
git pull --ff-only origin main
```

Why this is efficient:
- `git fetch` updates remote references safely,
- `git pull --ff-only` avoids accidental merge commits,
- `main` stays linear and predictable.

### 2. Create or switch to a feature branch

```bash
git switch -c yash-feature
# or, if the branch already exists:
git switch yash-feature
```

Recommended branch naming:
- `feat/...` for new features
- `docs/...` for documentation updates
- `fix/...` for bug fixes

### 3. Make your changes

After editing files, review the working tree:

```bash
git status
```

### 4. Stage and commit

```bash
git add .
git commit -m "docs: streamline README and workflow guidance"
```

Use clear commit messages:
- `docs:` for documentation
- `feat:` for new functionality
- `fix:` for corrections
- `chore:` for cleanup and maintenance

### 5. Push safely

For the first push of a branch:

```bash
git push -u origin yash-feature
```

For later updates:

```bash
git push
```

### 6. If you need to rebase safely

```bash
git fetch origin
git rebase origin/main
git push --force-with-lease origin yash-feature
```

This is the safest way to update a branch after rebasing because `--force-with-lease` protects against overwriting someone else’s remote work.

## Efficient Git Commands Worth Using

```bash
# See branch status clearly
git branch -vv

# Clean up stale remote tracking refs
git fetch --prune

# Compare branch with origin
git diff origin/main...HEAD

# Revert accidental files
git restore .

# Remove a branch after merge
git branch -d <branch-name>
```

## Useful Local Git Aliases

Add the following to your global Git config for a faster workflow:

```ini
[alias]
    st = status -sb
    co = checkout
    cob = checkout -b
    br = branch -vv
    lg = log --oneline --graph --decorate --all -20
    pu = push
    pr = pull --rebase
    fe = fetch --prune
    unstage = reset HEAD --
    undo = reset --soft HEAD~1
```

## Practical Advice

1. Never commit large `.pcap` files.
2. Keep one logical change per commit.
3. Prefer `git pull --ff-only` for `main` and `git pull --rebase` for feature branches.
4. Always verify `git status` before pushing.
5. Use `git fetch --prune` regularly to avoid stale branch confusion.

## Dataset Notes

The packet capture files are intentionally excluded by `.gitignore` because they are too large for normal Git tracking. Use the instructions in `DATA_COLLECTION.md` to generate the required traffic samples.

## Security and Collaboration Notes

- Keep your branch focused on one task.
- Do not push directly to `main` unless absolutely required.
- Use a descriptive branch name and matching commit message.
- Rebase only when you understand the branch history and remote state.

## Optional Helper Script

A simple helper script is available at `push-changes.sh` for repeatable pushes. Keep it lightweight and use it only when you want a faster push flow.


## 🤝 Contributing Guidelines

1. **Fork** the repository
2. **Create** a feature branch (`git checkout -b feat/amazing-feature`)
3. **Commit** your changes (`git commit -m 'feat: Add amazing feature'`)
4. **Push** to the branch (`git push -u origin feat/amazing-feature`)
5. **Open** a Pull Request

### Code Review Checklist
- [ ] Code is readable and well-commented
- [ ] Tests cover new functionality
- [ ] No hardcoded secrets/credentials
- [ ] Performance considerations addressed
- [ ] Documentation updated
- [ ] Follows project coding standards

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 👥 Authors & Acknowledgments

- **Yahiko** - Initial work - [yahiko-leader](https://github.com/yahiko-leader)

See also the list of [contributors](https://github.com/yahiko-leader/Detection-Of-Dns-Tunnels-in-Network-Traffic-Minor-Project-/contributors) who participated in this project.