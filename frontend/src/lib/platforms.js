export const PLATFORMS = [
  { id: 'github',   label: 'GitHub',   placeholder: 'https://github.com/owner/repo' },
  { id: 'gitlab',   label: 'GitLab',   placeholder: 'https://gitlab.com/group/project' },
  { id: 'codeberg', label: 'Codeberg', placeholder: 'https://codeberg.org/owner/repo' },
  { id: 'gitea',    label: 'Gitea',    placeholder: 'https://gitea.example.com/owner/repo' },
  { id: 'forgejo',  label: 'Forgejo',  placeholder: 'https://forgejo.example.com/owner/repo' }
];
export const platformLabel = (id) => PLATFORMS.find((p) => p.id === id)?.label ?? id;

export function repoName(r) {
  return r.platform === 'gitlab' ? r.repo_owner : `${r.repo_owner}/${r.repo_name}`;
}
