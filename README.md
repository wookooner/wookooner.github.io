# wookooner.github.io

[wookooner.github.io](https://wookooner.github.io/)의 Jekyll 소스 저장소입니다. Windows 커널 보안, 시스템 내부 구조, pwnable 학습 내용을 기록합니다.

## 콘텐츠 위치

- `_posts/`: 날짜가 있는 블로그 글
- `_glossary/`: Windows 커널·보안 용어 노트
- `_tabs/`: About, Categories, Tags, Archives, 용어집 탭
- `assets/`: 글에서 사용하는 이미지와 프런트엔드 자산
- `_config.yml`: 사이트 메타데이터와 Chirpy 설정
- `kernel-map.html`, `_data/kernel_map.yml`: Windows 커널 맵 뷰어 ([설명](docs/kernel-map/README.md))

## 기록 원칙

- 공식 문서와 공개 원문을 링크하고, 원문 관측과 작성자의 해석을 구분합니다.
- 재현하지 않은 내용은 `NOT_RUN`, 조건이 부족한 내용은 `BLOCKED`로 표시합니다.
- `VERIFIED`는 고정된 대상과 환경에서 직접 재현한 동작에만 사용합니다.
- 로컬 로그, 덤프, 인증정보, 사용자 경로와 비공개 자료는 게시하지 않습니다.

## 로컬 검증

Linux/macOS처럼 Ruby와 Bash가 같은 환경에 있으면 다음 명령으로 production 빌드와 내부 링크 검사를 실행합니다.

```bash
bash tools/test.sh
```

Windows Ruby와 WSL Bash가 분리된 환경에서는 PowerShell에서 같은 단계를 직접 실행합니다.

```powershell
$env:JEKYLL_ENV = 'production'
bundle exec jekyll b -d _site
bundle exec htmlproofer _site --disable-external --ignore-urls '/^http:\/\/127.0.0.1/,/^http:\/\/0.0.0.0/,/^http:\/\/localhost/'
```

배포는 `main` 브랜치 push 후 GitHub Actions의 **Build and Deploy** 워크플로가 담당합니다.

이 사이트는 [Chirpy](https://github.com/cotes2020/jekyll-theme-chirpy) 테마를 사용합니다.
