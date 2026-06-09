import os
import json
import subprocess
import sys
from github import Github


def run_semgrep():
    print("::: Запуск сканирования Semgrep... :::")
    cmd = ["semgrep", "scan", "--config=auto", "--json", "-o", "semgrep_output.json", "."]
    subprocess.run(cmd, capture_output=True, text=True)

    if not os.path.exists("semgrep_output.json"):
        print("Ошибка: Semgrep не сгенерировал отчет.")
        sys.exit(1)


def get_pr_changed_lines(pr):
    changed_files = {}
    files = pr.get_files()
    for file in files:
        if file.status in ["modified", "added"] and file.patch:
            changed_lines = []
            current_line = 0

            for line in file.patch.split("\n"):
                if line.startswith("@@"):
                    new_file_part = line.split("+")[1].split(" ")[0]
                    current_line = int(new_file_part.split(",")[0]) - 1
                elif line.startswith("-"):
                    continue
                else:
                    current_line += 1
                    if line.startswith("+"):
                        changed_lines.append(current_line)

            if changed_lines:
                changed_files[file.filename] = changed_lines

    return changed_files


def main():
    token = os.getenv("INPUT_GITHUB_TOKEN")
    event_path = os.getenv("GITHUB_EVENT_PATH")
    repo_name = os.getenv("GITHUB_REPOSITORY")

    if not token or not event_path or not repo_name:
        print("Ошибка: Отсутствуют переменные окружения GitHub.")
        sys.exit(1)

    g = Github(token)
    repo = g.get_repo(repo_name)

    with open(event_path, "r") as f:
        event_data = json.load(f)

    pr_number = event_data.get("pull_request", {}).get("number")
    if not pr_number:
        print("Это событие не является Pull Request. Выход.")
        sys.exit(1)

    pr = repo.get_pull_request(pr_number)

    run_semgrep()

    print("::: Получение Diff из Pull Request... :::")
    changed_info = get_pr_changed_lines(pr)

    with open("semgrep_output.json", "r", encoding="utf-8") as f:
        sast_data = json.load(f)

    results = sast_data.get("results", [])
    print(f"Semgrep нашел уязвимостей всего: {len(results)}")

    comments_sent = 0
    for issue in results:
        file_path = issue.get("path")
        if file_path.startswith("./"):
            file_path = file_path[2:]

        line_num = issue.get("start", {}).get("line")
        message = issue.get("extra", {}).get("message")
        rule_id = issue.get("check_id")

        if file_path in changed_info and line_num in changed_info[file_path]:
            print(f"Фильтр пройден! Отправка комментария для {file_path}:{line_num}")

            body = (
                f"⚠️ **[SAST Bot Alert]** Обнаружена потенциальная уязвимость!\n\n"
                f"**Правило:** `{rule_id}`\n"
                f"**Описание:** {message}\n\n"
                f"*Рекомендация: Исправьте данный участок кода согласно правилам безопасной разработки.*"
            )

            try:
                commit = repo.get_commit(pr.head.sha)
                pr.create_review_comment(
                    body=body,
                    commit=commit,
                    path=file_path,
                    line=line_num
                )
                comments_sent += 1
            except Exception as e:
                print(f"Не удалось отправить комментарий: {e}")

    print(f"::: Работа завершена. Отправлено комментариев: {comments_sent} :::")


if __name__ == "__main__":
    main()