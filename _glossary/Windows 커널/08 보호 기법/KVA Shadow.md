---
title: "KVA Shadow"
ko: "커널 가상 주소 섀도"
kind: mitigation
aliases: ["KPTI", "Kernel Virtual Address Shadow", "Meltdown mitigation"]
summary: "Meltdown 대응으로 사용자 모드일 때 커널 주소 대부분을 페이지 테이블에서 빼두는 Windows 기능. Linux의 KPTI에 해당한다."
related: ["[[CR3]]", "[[KiSystemCall64]]", "[[Paging]]"]
status: draft
---

## 어떻게 쓰이나

- 프로세스마다 커널용·사용자용 페이지 테이블(두 개의 [[CR3]])을 두고, 커널 진입·복귀 때 전환한다.
- 그래서 [[KiSystemCall64|시스템 콜 진입점]]이 `KiSystemCall64Shadow` 같은 shadow 버전으로 바뀐다.
- 2018년 Meltdown(CVE-2017-5754) 패치로 도입. 취약하지 않은 CPU에서는 꺼져 있다.

## 헷갈리는 점

- "Shadow"라는 이름 때문에 Shadow [[SSDT]]와 헷갈리기 쉽지만 관계없다.

## 확인 방법

- Sysinternals·PowerShell 모듈 `SpeculationControl`의 `Get-SpeculationControlSettings`
