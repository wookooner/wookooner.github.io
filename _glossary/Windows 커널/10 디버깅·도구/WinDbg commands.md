---
title: "WinDbg 자주 쓰는 명령"
ko: "WinDbg commands"
kind: tool
aliases: ["WinDbg commands", "!analyze", "!process", "dt nt!", "!pool", "!pte", "!drvobj"]
summary: "커널 분석에서 자주 쓰는 WinDbg 명령 모음."
related: ["[[WinDbg]]", "[[Symbols]]", "[[Bug check]]"]
status: draft
---

## 기본

| 명령 | 하는 일 |
|---|---|
| `.symfix` → `.reload` | 심볼 경로를 Microsoft 서버로 설정하고 다시 읽기 |
| `lm` / `lm m nt` | 로드된 모듈 목록 / 특정 모듈 |
| `x nt!Ps*` | 이름 패턴으로 심볼 찾기 |
| `dt nt!_EPROCESS` | 구조체 필드와 오프셋 (주소를 붙이면 값까지) |
| `db` `dd` `dq` `dps` | 메모리 보기 (바이트, 4바이트, 8바이트, 포인터+심볼) |
| `u` / `uf` | 역어셈블 / 함수 전체 |
| `bp` `bu` `ba` | 브레이크포인트 (주소, 모듈 로드 전 예약, 메모리 접근) |
| `g` `p` `t` | 계속 실행, 한 줄 실행(넘어가기), 한 줄 실행(들어가기) |
| `k` / `kb` | 호출 스택 |
| `r` | 레지스터 |
| `? 식` / `poi(주소)` | 값 계산 / 주소에서 포인터 읽기 |

## 커널 확장 명령

| 명령 | 하는 일 |
|---|---|
| `!analyze -v` | 크래시 원인 요약 ([[Bug check]]) |
| `!process 0 0` | 전체 프로세스 목록 ([[EPROCESS]]) |
| `!thread` | 스레드 상태 ([[ETHREAD]]) |
| `!token` | 토큰 ([[TOKEN]]) |
| `!object` | 객체·네임스페이스 ([[Object namespace]]) |
| `!handle` | 핸들 ([[HANDLE]]) |
| `!drvobj` / `!devobj` | 드라이버·장치 객체 ([[DRIVER_OBJECT]], [[DEVICE_OBJECT]]) |
| `!irp` | IRP ([[IRP]]) |
| `!pool` / `!poolfind` | 풀 블록 / 태그로 찾기 ([[Kernel pool]]) |
| `!pte` | 페이지 테이블 항목 ([[PTE]]) |
| `!irql` | 현재 IRQL ([[IRQL]]) |

## 헷갈리는 점

- 오프셋은 빌드마다 다르다. 노트나 글에 적힌 오프셋 대신 항상 `dt`로 확인한다.
- `bp`는 지금 주소가 정해진 곳에, `bu`는 아직 로드 안 된 드라이버 함수에 건다.
