# Detection-Of-Dns-Tunnels-in-Network-Traffic-Minor-Project-

This repository contains the code, documentation, and progress for a minor project focused on detecting DNS tunneling in network traffic.

## Development Workflow

This guide outlines the standard Git workflow for contributing to this project.

### 1. Clone the Repository (First-Time Setup)

If you haven't downloaded the project to your local machine yet, clone it using the following command:

```bash
git clone https://github.com/yahiko-leader/Detection-Of-Dns-Tunnels-in-Network-Traffic-Minor-Project-.git
cd Detection-Of-Dns-Tunnels-in-Network-Traffic-Minor-Project-
```

### 2. Create and Switch to a New Branch

Never work directly on the `main` branch. Before starting new work, always pull the latest changes for `main` and create a new feature branch.

```bash
# 1. Make sure your main branch is up-to-date
git checkout main
git pull origin main

# 2. Create a new branch for your feature and switch to it
git checkout -b <your-branch-name>
# Example: git checkout -b feat/analyze-dns-packets
```

### 3. Make and Commit Your Changes

After creating or editing files on your feature branch, follow these steps to commit them.

```bash
# Add the files you want to commit (use '.' for all changes)
git add .

# Commit your changes with a clear, descriptive message
git commit -m "feat: Add new feature for DNS packet analysis"
```

### 4. Push Your Branch to GitHub

Upload your local branch and its commits to the remote repository on GitHub.

```bash
# The -u flag sets the upstream branch for the first push
git push -u origin <your-branch-name>
```

After the first push, you can simply use `git push` for subsequent updates on that same branch.

---

## 🚀 Efficient Git Workflow Methods

### Efficient Pulling Strategies

#### Option A: Standard Pull (Merge) - Recommended for Beginners
```bash
git pull origin main
```
- Creates a merge commit
- Preserves exact history
- Safe for shared branches

#### Option B: Pull with Rebase - Cleaner History (Recommended)
```bash
git pull --rebase origin main
# Or configure globally:
git config --global pull.rebase true
```
- Replays your commits on top of upstream changes
- Linear history, no merge commits
- **Use only on local/private branches**

#### Option C: Fetch + Merge/Rebase (Most Control)
```bash
# 1. Fetch latest changes without merging
git fetch origin

# 2. Review what changed
git log HEAD..origin/main --oneline
git diff HEAD..origin/main

# 3. Choose your integration strategy
git merge origin/main      # Merge strategy
git rebase origin/main     # Rebase strategy (cleaner)
```

### Efficient Pushing Strategies

#### First Push (Set Upstream)
```bash
git push -u origin <branch-name>
```

#### Subsequent Pushes
```bash
git push                    # If upstream is set
git push origin <branch-name>  # Explicit
```

#### Force Push with Lease (Safer than --force)
```bash
# Use after rebasing or amending commits
git push --force-with-lease origin <branch-name>
```
- Prevents overwriting others' work
- Fails if remote has new commits you don't have

#### Push All Branches
```bash
git push --all origin
```

### Efficient Branch Management

#### Create Branch from Specific Commit/Tag
```bash
git checkout -b <new-branch> <commit-hash>
git checkout -b <new-branch> v1.0.0
```

#### Rename Current Branch
```bash
git branch -m <new-name>
```

#### Delete Local Branch
```bash
git branch -d <branch-name>      # Safe delete (merged)
git branch -D <branch-name>      # Force delete
```

#### Delete Remote Branch
```bash
git push origin --delete <branch-name>
```

#### List Branches with Last Commit Info
```bash
git branch -vv                    # Local branches with upstream
git branch -r                     # Remote branches
git branch -a                     # All branches
```

#### Clean Up Merged Branches
```bash
# Delete local branches already merged into main
git branch --merged main | grep -v "main" | xargs -n 1 git branch -d

# Prune remote tracking branches
git fetch -p
```

---

## 📝 Commit Message Conventions

Follow [Conventional Commits](https://www.conventionalcommits.org/) for clear history:

```bash
# Format: <type>(<scope>): <description>

# Types:
feat:     New feature
fix:      Bug fix
docs:     Documentation changes
style:    Code style (formatting, semicolons, etc.)
refactor: Code restructuring without behavior change
test:     Adding/updating tests
chore:    Maintenance tasks (build, deps, etc.)
perf:     Performance improvements
ci:       CI/CD changes

# Examples:
git commit -m "feat(dns): Add entropy-based tunneling detection"
git commit -m "fix(pcap): Handle malformed DNS packets gracefully"
git commit -m "docs: Update API documentation for packet parser"
git commit -m "refactor(ml): Extract feature engineering to separate module"
```

### Commit Best Practices
- **One logical change per commit**
- **Write imperative mood**: "Add feature" not "Added feature"
- **First line ≤ 50 chars**, body ≤ 72 chars
- **Reference issues**: `fixes #123`, `refs #456`

---

## 🔄 Pull Request Workflow

### 1. Create Pull Request
- Push your branch: `git push -u origin <branch-name>`
- Open PR on GitHub with descriptive title and description
- Link related issues: `Closes #123`

### 2. PR Description Template
```markdown
## Summary
Brief description of changes

## Changes Made
- Change 1
- Change 2

## Testing
- [ ] Unit tests pass
- [ ] Integration tests pass
- [ ] Manual testing completed

## Screenshots (if applicable)

## Checklist
- [ ] Code follows project style guide
- [ ] Self-review completed
- [ ] Documentation updated
- [ ] No breaking changes (or documented)
```

### 3. Keep PR Updated
```bash
# Update your branch with latest main
git checkout main
git pull origin main
git checkout <your-branch>
git rebase main          # Or: git merge main
git push --force-with-lease origin <your-branch>
```

### 4. After Approval & Merge
```bash
# Clean up local and remote
git checkout main
git pull origin main
git branch -d <your-branch>
git push origin --delete <your-branch>
```

---

## ⚙️ Useful Git Aliases (Add to ~/.gitconfig)

```ini
[alias]
    # Status & Log
    st = status -sb
    lg = log --oneline --graph --decorate --all -20
    lga = log --oneline --graph --decorate --all
    last = log -1 HEAD --stat
    
    # Branching
    co = checkout
    cob = checkout -b
    br = branch -vv
    bra = branch -a
    
    # Diffing
    df = diff
    dfc = diff --cached
    dft = difftool
    
    # Staging
    aa = add -A
    ap = add -p
    
    # Committing
    cm = commit -m
    ca = commit --amend
    cane = commit --amend --no-edit
    
    # Pushing/Pulling
    pu = push
    puf = push --force-with-lease
    pur = pull --rebase
    fe = fetch --prune
    
    # Cleanup
    clean-branches = !git branch --merged main | grep -v 'main' | xargs -n 1 git branch -d
    prune = fetch --prune
    
    # Utility
    undo = reset --soft HEAD~1
    unstage = reset HEAD --
    discard = checkout --
    wip = commit -m "WIP" --no-verify
```

---

## 🛠️ Project Setup & Development

### Prerequisites
- Python 3.8+
- Git 2.30+
- Virtual environment tool (venv, conda, or poetry)

### Initial Setup
```bash
# 1. Clone and enter
git clone https://github.com/yahiko-leader/Detection-Of-Dns-Tunnels-in-Network-Traffic-Minor-Project-.git
cd Detection-Of-Dns-Tunnels-in-Network-Traffic-Minor-Project-

# 2. Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# 3. Install dependencies
pip install -r requirements.txt
# Or if using poetry:
poetry install

# 4. Verify setup
python -m pytest tests/ -v
```

### Development Commands
```bash
# Run tests
pytest                    # All tests
pytest tests/test_dns.py  # Specific test file
pytest -k "test_entropy"  # Filter by name

# Code quality
black .                   # Format code
flake8 .                  # Lint
mypy .                    # Type check

# Pre-commit (install once: pre-commit install)
pre-commit run --all-files
```

---

## 🔧 Troubleshooting Common Issues

### "Rejected: non-fast-forward"
```bash
# Your branch is behind remote
git pull --rebase origin <branch>
git push --force-with-lease origin <branch>
```

### "Your branch and 'origin/main' have diverged"
```bash
# Option 1: Rebase (cleaner)
git pull --rebase origin main

# Option 2: Merge (preserves history)
git pull origin main
```

### Accidentally Committed to Main
```bash
# 1. Create branch from current state
git branch feature/my-work

# 2. Reset main to match remote
git fetch origin
git reset --hard origin/main

# 3. Switch to your branch
git checkout feature/my-work
```

### Lost Commits After Reset/Rebase
```bash
# Find lost commits
git reflog

# Recover specific commit
git checkout <commit-hash>
git checkout -b recovery-branch
```

### Large File Rejected (>100MB)
```bash
# Remove from history (use BFG or git-filter-repo)
# Then add to .gitignore
echo "*.pcap" >> .gitignore
git add .gitignore
git commit -m "chore: Ignore large pcap files"
```

---

## 📚 Additional Resources

- [Git Documentation](https://git-scm.com/doc)
- [Conventional Commits](https://www.conventionalcommits.org/)
- [GitHub Flow](https://guides.github.com/introduction/flow/)
- [Atlassian Git Tutorials](https://www.atlassian.com/git/tutorials)
- [Oh Shit, Git!?!](https://ohshitgit.com/) - Common fixes

---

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