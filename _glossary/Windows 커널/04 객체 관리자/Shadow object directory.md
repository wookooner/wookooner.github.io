---
title: "섀도 객체 디렉터리"
ko: "Shadow object directory"
kind: concept
aliases: ["Shadow object directory", "Shadow directory", "NtCreateDirectoryObjectEx"]
summary: "객체 디렉터리에서 이름을 못 찾으면 대신 찾아볼 '뒤쪽 디렉터리'를 지정하는 기능. 심볼릭 링크 없이 이름 조회 결과를 바꿀 수 있다."
defined_in: "NtCreateDirectoryObjectEx의 섀도 디렉터리 핸들 인자 (비문서 시스템 콜)"
related: ["[[Object namespace]]", "[[Symbolic link]]", "[[Symbolic link mitigation]]"]
status: draft
---

## 어떻게 쓰이나

- `NtCreateDirectoryObjectEx`로 디렉터리를 만들 때 섀도 디렉터리 핸들을 주면, 새 디렉터리에 없는 이름은 섀도 디렉터리에서 찾는다.
- Forshaw는 샌드박스에서 Object Manager 심볼릭 링크가 막히자(→ [[Symbolic link mitigation]]) 섀도 디렉터리로 경로를 돌려 폰트 TOCTOU(CVE-2016-3219)를 익스플로잇했다.

## 헷갈리는 점

- 심볼릭 링크 객체가 아니어서 [[Symbolic link mitigation|심볼릭 링크 완화]] 규칙에 걸리지 않는다.

## 확인 방법

- `!object <디렉터리 경로>`, `dt nt!_OBJECT_DIRECTORY` (섀도 관련 필드 이름은 빌드마다 확인).
