//! Audit the roles assigned to repositories and who holds them.
//!
//! For each repo we combine direct user collaborators and teams, grouping the
//! holders by role name. GitHub reports the *effective* role of a user (the
//! highest role after considering repo, team, organization and enterprise
//! grants), so this audit is a "who has which role on this repo" view rather
//! than a pure list of repo-level grants. Users whose effective role is already
//! covered by a team they belong to are omitted: the team is shown instead.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;

use colored::Colorize;
use serde::Deserialize;

use crate::constants::DEFAULT_PAGE_SIZE;
use crate::{create_csv_writer, csv_escape, fetch_team_members, GitHubClient, Permissions};

const CSV_HEADER: &str = "Repo,Role,Type(User/Team),User/Team Name";

/// A collaborator of a repository, as returned by the collaborators endpoint.
#[derive(Debug, Deserialize, Hash, Eq, PartialEq)]
struct RepoCollaborator {
    login: String,
    #[serde(default)]
    role_name: Option<String>,
    permissions: Permissions,
}

/// A team with access to a repository, as returned by the repository teams
/// endpoint.
#[derive(Debug, Deserialize, Hash, Eq, PartialEq)]
struct RepoTeam {
    slug: String,
    #[serde(default)]
    role_name: Option<String>,
    #[serde(default)]
    permission: Option<String>,
    #[serde(default)]
    permissions: Option<Permissions>,
}

impl RepoCollaborator {
    /// The role GitHub reports for this collaborator, falling back to the
    /// highest legacy permission when `role_name` is not present.
    fn role(&self) -> String {
        self.role_name
            .clone()
            .unwrap_or_else(|| display_role(&self.permissions.highest_perm()))
    }
}

impl RepoTeam {
    /// The role assigned to this team. GitHub exposes it as `permission`
    /// (which can also be a custom role name); `role_name` is used when
    /// present, and the permission booleans are the last resort.
    fn role(&self) -> String {
        self.role_name
            .clone()
            .or_else(|| self.permission.clone())
            .map(|role| display_role(&role))
            .or_else(|| {
                self.permissions
                    .as_ref()
                    .map(|permissions| display_role(&permissions.highest_perm()))
            })
            .unwrap_or_else(|| "Unknown".to_string())
    }
}

/// Turn GitHub's role identifiers into display names while preserving custom
/// role names unchanged.
fn display_role(role: &str) -> String {
    match role.to_ascii_lowercase().as_str() {
        "admin" => "Admin".to_string(),
        "maintain" => "Maintain".to_string(),
        "write" | "push" => "Write".to_string(),
        "triage" => "Triage".to_string(),
        "read" | "pull" => "Read".to_string(),
        "none" => "None".to_string(),
        _ => role.to_string(),
    }
}

/// Order roles from the most to the least privileged, with custom roles last
/// in alphabetical order.
fn role_rank(role: &str) -> (u8, String) {
    let rank = match role {
        "Admin" => 0,
        "Maintain" => 1,
        "Write" => 2,
        "Triage" => 3,
        "Read" => 4,
        "None" => 5,
        _ => 6,
    };
    (rank, role.to_ascii_lowercase())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct RoleHolders {
    users: BTreeSet<String>,
    teams: BTreeSet<String>,
}

/// Group collaborators and teams by their role.
fn group_roles(
    collaborators: Vec<RepoCollaborator>,
    teams: Vec<RepoTeam>,
) -> BTreeMap<String, RoleHolders> {
    let mut roles: BTreeMap<String, RoleHolders> = BTreeMap::new();

    for collaborator in collaborators {
        roles
            .entry(collaborator.role())
            .or_default()
            .users
            .insert(collaborator.login);
    }

    for team in teams {
        roles
            .entry(team.role())
            .or_default()
            .teams
            .insert(team.slug);
    }

    roles
}

/// Built-in repository roles, ordered from most to least privileged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BuiltInRole {
    Admin,
    Maintain,
    Write,
    Triage,
    Read,
    None,
}

fn builtin_role(role: &str) -> Option<BuiltInRole> {
    match role {
        "Admin" => Some(BuiltInRole::Admin),
        "Maintain" => Some(BuiltInRole::Maintain),
        "Write" => Some(BuiltInRole::Write),
        "Triage" => Some(BuiltInRole::Triage),
        "Read" => Some(BuiltInRole::Read),
        "None" => Some(BuiltInRole::None),
        _ => None,
    }
}

/// Whether a team role grants at least the same access as the user's effective
/// role. Custom roles are only considered to cover themselves, because GitHub
/// does not expose a global ordering between custom roles.
fn team_covers(team_role: &str, user_role: &str) -> bool {
    match (builtin_role(team_role), builtin_role(user_role)) {
        (Some(team), Some(user)) => team <= user,
        (None, None) => team_role.eq_ignore_ascii_case(user_role),
        _ => false,
    }
}

fn fetch_team_member_logins(client: &GitHubClient, slug: &str) -> Option<HashSet<String>> {
    match fetch_team_members(client, slug) {
        Ok(members) => Some(members.into_keys().collect()),
        Err(e) => {
            println!(
                "{} {}: {e}",
                "Warning! I couldn't fetch members of team".yellow(),
                slug.white()
            );
            None
        }
    }
}

/// Drop users whose effective role is already covered by a team they belong to.
///
/// This avoids listing the same access twice: the team is shown under its role,
/// and only users whose access is not explained by one of their teams remain in
/// the user lists.
fn filter_users_covered_by_teams(
    collaborators: Vec<RepoCollaborator>,
    user_team_roles: &HashMap<String, Vec<String>>,
) -> Vec<RepoCollaborator> {
    collaborators
        .into_iter()
        .filter(|collaborator| {
            let user_role = collaborator.role();
            match user_team_roles.get(&collaborator.login) {
                Some(team_roles) => !team_roles
                    .iter()
                    .any(|team_role| team_covers(team_role, &user_role)),
                None => true,
            }
        })
        .collect()
}

fn fetch_collaborators(client: &GitHubClient, repo: &str) -> Result<Vec<RepoCollaborator>, String> {
    Ok(client
        .get_paginated::<RepoCollaborator>(
            &format!("/repos/{}/{repo}/collaborators", client.org()),
            DEFAULT_PAGE_SIZE,
            Some("affiliation=direct"),
        )?
        .into_iter()
        .collect())
}

fn fetch_teams(client: &GitHubClient, repo: &str) -> Result<Vec<RepoTeam>, String> {
    Ok(client
        .get_paginated::<RepoTeam>(
            &format!("/repos/{}/{repo}/teams", client.org()),
            DEFAULT_PAGE_SIZE,
            None,
        )?
        .into_iter()
        .collect())
}

fn fetch_roles(
    client: &GitHubClient,
    repo: &str,
    member_cache: &mut HashMap<String, Option<HashSet<String>>>,
) -> Result<BTreeMap<String, RoleHolders>, String> {
    let collaborators = fetch_collaborators(client, repo)?;
    let teams = fetch_teams(client, repo)?;

    // With no direct users there is nothing to deduplicate against the teams.
    if collaborators.is_empty() {
        return Ok(group_roles(collaborators, teams));
    }

    // Which roles does each direct collaborator get through the repo's teams?
    let mut user_team_roles: HashMap<String, Vec<String>> = HashMap::new();
    for team in &teams {
        let members = member_cache
            .entry(team.slug.clone())
            .or_insert_with(|| fetch_team_member_logins(client, &team.slug));
        if let Some(members) = members {
            let team_role = team.role();
            for user in members.iter() {
                user_team_roles
                    .entry(user.clone())
                    .or_default()
                    .push(team_role.clone());
            }
        }
    }

    let collaborators = filter_users_covered_by_teams(collaborators, &user_team_roles);
    Ok(group_roles(collaborators, teams))
}

/// Keep only the role matching `wanted` (case-insensitively). The map has
/// already been normalized through `display_role`, so built-in aliases such as
/// `write`/`push` match each other.
fn filter_roles(
    roles: BTreeMap<String, RoleHolders>,
    wanted: &str,
) -> BTreeMap<String, RoleHolders> {
    roles
        .into_iter()
        .filter(|(role, _)| role.eq_ignore_ascii_case(wanted))
        .collect()
}

/// Roles sorted from most to least privileged, with custom roles last.
fn sorted_roles(roles: &BTreeMap<String, RoleHolders>) -> Vec<(&String, &RoleHolders)> {
    let mut roles: Vec<_> = roles.iter().collect();
    roles.sort_by_key(|(role, _)| role_rank(role));
    roles
}

/// One CSV row per holder, in the same order as the console report.
fn role_rows(repo: &str, roles: &BTreeMap<String, RoleHolders>) -> Vec<String> {
    let mut rows = vec![];

    for (role, holders) in sorted_roles(roles) {
        for user in &holders.users {
            rows.push(format!(
                "{},{},{},{}",
                csv_escape(repo),
                csv_escape(role),
                "User",
                csv_escape(user)
            ));
        }
        for team in &holders.teams {
            rows.push(format!(
                "{},{},{},{}",
                csv_escape(repo),
                csv_escape(role),
                "Team",
                csv_escape(team)
            ));
        }
    }

    rows
}

fn print_repo_roles(repo: &str, roles: &BTreeMap<String, RoleHolders>) {
    println!("{} {}", "Repo:".yellow(), repo.white().bold());

    if roles.is_empty() {
        println!("   {}", "No role assignments found".yellow());
        return;
    }

    for (role, holders) in sorted_roles(roles) {
        println!("  {}", role.white().bold());
        if !holders.users.is_empty() {
            println!(
                "    {} {}",
                "Users:".green(),
                holders
                    .users
                    .iter()
                    .map(|user| user.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if !holders.teams.is_empty() {
            println!(
                "    {} {}",
                "Teams:".green(),
                holders
                    .teams
                    .iter()
                    .map(|team| team.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
}

/// Run the repository roles audit on the given repos, or on all org repos when
/// no list is provided. When `role_name` is set, only repos that have holders
/// for that role are printed, followed by a summary.
pub fn run_audit(
    client: GitHubClient,
    repos: Option<Vec<String>>,
    role_name: Option<String>,
    csv: bool,
) {
    let role_filter = role_name.as_deref().map(display_role);
    let repos = client.resolve_repos(repos);

    println!("{}", "Performing the repository roles audit...".yellow());

    let mut examined = 0usize;
    let mut matched = 0usize;
    let mut failed = 0usize;
    let mut member_cache: HashMap<String, Option<HashSet<String>>> = HashMap::new();
    let mut csv_rows: Vec<String> = vec![];

    for repo in repos {
        match fetch_roles(&client, &repo, &mut member_cache) {
            Ok(roles) => {
                examined += 1;

                let roles = match role_filter.as_deref() {
                    Some(wanted) => filter_roles(roles, wanted),
                    None => roles,
                };

                // With a filter, stay quiet about repos that do not have the
                // requested role; the summary reports how many matched.
                if role_filter.is_some() && roles.is_empty() {
                    continue;
                }
                if role_filter.is_some() {
                    matched += 1;
                }

                if csv {
                    csv_rows.extend(role_rows(&repo, &roles));
                } else {
                    print_repo_roles(&repo, &roles);
                }
            }
            Err(e) => {
                failed += 1;
                println!(
                    "{} {}: {e}",
                    "Warning! I couldn't fetch the roles for repo".yellow(),
                    repo.white()
                );
            }
        }
        if !csv {
            println!();
        }
    }

    if csv {
        let csv_file = "output/repo_roles.csv";
        let mut writer = create_csv_writer(csv_file);
        writeln!(writer, "{CSV_HEADER}").expect("Could not write to CSV file");
        for row in &csv_rows {
            writeln!(writer, "{row}").expect("Could not write to CSV file");
        }
        println!(
            "{} {}",
            "Successfully written file".green(),
            csv_file.white()
        );
    }

    if let Some(wanted) = role_filter {
        println!(
            "{} '{}' {} {} {}",
            "Role".green(),
            wanted.white(),
            "was found in".green(),
            matched.to_string().white(),
            format!("of {examined} repositories examined").green()
        );
        if failed > 0 {
            println!(
                "{} {}",
                "Repositories that could not be examined:".yellow(),
                failed.to_string().white()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collaborator(json: &str) -> RepoCollaborator {
        serde_json::from_str(json).unwrap()
    }

    fn team(json: &str) -> RepoTeam {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn display_role_maps_built_in_roles() {
        assert_eq!(display_role("admin"), "Admin");
        assert_eq!(display_role("push"), "Write");
        assert_eq!(display_role("pull"), "Read");
        assert_eq!(display_role("triage"), "Triage");
        assert_eq!(display_role("maintain"), "Maintain");
    }

    #[test]
    fn display_role_preserves_custom_roles() {
        assert_eq!(display_role("Custom Role 1"), "Custom Role 1");
    }

    #[test]
    fn collaborator_role_prefers_role_name() {
        let c = collaborator(
            r#"{"login":"alice","role_name":"Custom Role 1","permissions":{"pull":true,"triage":true,"push":true,"maintain":true,"admin":false}}"#,
        );
        assert_eq!(c.role(), "Custom Role 1");
    }

    #[test]
    fn collaborator_role_falls_back_to_highest_permission() {
        let c = collaborator(
            r#"{"login":"alice","permissions":{"pull":true,"triage":false,"push":true,"maintain":false,"admin":false}}"#,
        );
        assert_eq!(c.role(), "Write");
    }

    #[test]
    fn team_role_uses_permission() {
        let t = team(r#"{"slug":"core","permission":"push"}"#);
        assert_eq!(t.role(), "Write");
    }

    #[test]
    fn group_roles_groups_users_and_teams() {
        let collaborators = vec![
            collaborator(
                r#"{"login":"alice","role_name":"Write","permissions":{"pull":true,"triage":false,"push":true,"maintain":false,"admin":false}}"#,
            ),
            collaborator(
                r#"{"login":"bob","role_name":"Admin","permissions":{"pull":true,"triage":true,"push":true,"maintain":true,"admin":true}}"#,
            ),
        ];
        let teams = vec![
            team(r#"{"name":"Core","slug":"core","permission":"push"}"#),
            team(r#"{"name":"Release","slug":"release","permission":"Custom Role 1"}"#),
        ];

        let roles = group_roles(collaborators, teams);
        assert_eq!(
            roles["Write"].users.iter().collect::<Vec<_>>(),
            vec!["alice"]
        );
        assert_eq!(
            roles["Write"].teams.iter().collect::<Vec<_>>(),
            vec!["core"]
        );
        assert_eq!(roles["Admin"].users.iter().collect::<Vec<_>>(), vec!["bob"]);
        assert_eq!(
            roles["Custom Role 1"].teams.iter().collect::<Vec<_>>(),
            vec!["release"]
        );
    }

    #[test]
    fn filter_roles_matches_builtin_case_insensitively() {
        let roles = group_roles(
            vec![collaborator(
                r#"{"login":"alice","role_name":"Write","permissions":{"pull":true,"triage":false,"push":true,"maintain":false,"admin":false}}"#,
            )],
            vec![],
        );

        let filtered = filter_roles(roles, &display_role("write"));
        assert_eq!(filtered.len(), 1);
        assert!(filtered.contains_key("Write"));
    }

    #[test]
    fn filter_roles_keeps_custom_roles_and_drops_others() {
        let roles = group_roles(
            vec![collaborator(
                r#"{"login":"alice","role_name":"Write","permissions":{"pull":true,"triage":false,"push":true,"maintain":false,"admin":false}}"#,
            )],
            vec![team(r#"{"slug":"release","permission":"Custom Role 1"}"#)],
        );

        let filtered = filter_roles(roles, "Custom Role 1");
        assert_eq!(filtered.keys().collect::<Vec<_>>(), vec!["Custom Role 1"]);
    }

    #[test]
    fn filter_roles_returns_empty_when_role_is_absent() {
        let roles = group_roles(
            vec![collaborator(
                r#"{"login":"alice","role_name":"Write","permissions":{"pull":true,"triage":false,"push":true,"maintain":false,"admin":false}}"#,
            )],
            vec![],
        );

        assert!(filter_roles(roles, "Admin").is_empty());
    }

    #[test]
    fn team_covers_builtin_roles_at_or_above_user_role() {
        assert!(team_covers("Admin", "Write"));
        assert!(team_covers("Write", "Write"));
        assert!(!team_covers("Write", "Admin"));
        assert!(team_covers("Read", "None"));
    }

    #[test]
    fn team_covers_custom_roles_only_by_name() {
        assert!(team_covers("Custom Role 1", "custom role 1"));
        assert!(!team_covers("Custom Role 1", "Custom Role 2"));
        assert!(!team_covers("Admin", "Custom Role 1"));
        assert!(!team_covers("Custom Role 1", "Admin"));
    }

    #[test]
    fn users_covered_by_teams_are_removed() {
        let users = vec![
            collaborator(
                r#"{"login":"alice","role_name":"Admin","permissions":{"pull":true,"triage":true,"push":true,"maintain":true,"admin":true}}"#,
            ),
            collaborator(
                r#"{"login":"bob","role_name":"Admin","permissions":{"pull":true,"triage":true,"push":true,"maintain":true,"admin":true}}"#,
            ),
            collaborator(
                r#"{"login":"carol","role_name":"Admin","permissions":{"pull":true,"triage":true,"push":true,"maintain":true,"admin":true}}"#,
            ),
        ];
        let team_roles = HashMap::from([
            ("alice".to_string(), vec!["Admin".to_string()]),
            ("carol".to_string(), vec!["Write".to_string()]),
        ]);

        let filtered = filter_users_covered_by_teams(users, &team_roles);
        assert_eq!(
            filtered
                .iter()
                .map(|collaborator| collaborator.login.as_str())
                .collect::<Vec<_>>(),
            vec!["bob", "carol"]
        );
    }

    #[test]
    fn role_rows_emit_one_row_per_user_and_team() {
        let roles = group_roles(
            vec![
                collaborator(
                    r#"{"login":"alice","role_name":"Write","permissions":{"pull":true,"triage":false,"push":true,"maintain":false,"admin":false}}"#,
                ),
                collaborator(
                    r#"{"login":"bob","role_name":"Admin","permissions":{"pull":true,"triage":true,"push":true,"maintain":true,"admin":true}}"#,
                ),
            ],
            vec![
                team(r#"{"slug":"core","permission":"push"}"#),
                team(r#"{"slug":"release","permission":"Custom Role 1"}"#),
            ],
        );

        assert_eq!(
            role_rows("repo", &roles),
            vec![
                "repo,Admin,User,bob",
                "repo,Write,User,alice",
                "repo,Write,Team,core",
                "repo,Custom Role 1,Team,release",
            ]
        );
    }
}
