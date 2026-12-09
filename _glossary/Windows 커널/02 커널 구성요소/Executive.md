---
title: "Executive"
ko: "실행부"
kind: component
aliases: ["실행부", "Windows Executive"]
summary: "ntoskrnl.exe의 상위 계층. 객체·I/O·메모리·프로세스·보안·레지스트리 같은 \"관리자(Manager)\"들의 묶음."
defined_in: "ntoskrnl.exe"
related: ["[[ntoskrnl.exe]]", "[[Function prefixes]]", "[[EPROCESS]]", "[[KPROCESS]]"]
status: draft
---

## 어떻게 쓰이나

- 구성: [[Object Manager]], [[IO Manager]], [[Memory Manager]], [[Process Manager]], [[Security Reference Monitor]], [[Configuration Manager]], 전원·PnP 관리자 등.
- 아래의 **커널 계층**(Ke/Ki 함수)은 스케줄링·동기화·인터럽트 같은 저수준 일을 맡는다.
- 구조체 이름의 **E**(Executive)와 **K**(Kernel)가 이 계층 구분이다: [[EPROCESS|_EPROCESS]] ⊃ [[KPROCESS|_KPROCESS]], [[ETHREAD|_ETHREAD]] ⊃ [[KTHREAD|_KTHREAD]].

## 헷갈리는 점

- "커널"이라는 말이 ntoskrnl 전체를 가리킬 때도, 그 안의 Ke 계층만 가리킬 때도 있다.
