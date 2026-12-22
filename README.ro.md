# skillcheck (RO)

skillcheck verifică Agent Skills (fișiere SKILL.md) înainte să le instalezi.

Ce face:

- Verifică formatul: frontmatter, nume, descriere, fișiere lipsă.
- Caută riscuri de securitate: scripturi descărcate și rulate direct în shell, citiri ale cheilor SSH, prompt injection, caractere Unicode invizibile, chei API scrise în cod.
- Măsoară costul în tokeni al fiecărui skill.
- Găsește skill-uri cu descrieri aproape identice, pe care agentul le confundă.
- Dă o notă de la A la F și un scor 0–100.
- Exportă text, JSON, Markdown, SARIF (GitHub code scanning) și badge.

Pornire rapidă:

```bash
pip install git+https://github.com/flaviusfulga/skillcheck
skillcheck ~/.claude/skills
```

Detalii complete în [README.md](README.md).
