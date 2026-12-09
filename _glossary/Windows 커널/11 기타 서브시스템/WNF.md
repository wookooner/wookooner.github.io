---
title: "WNF"
ko: "Windows 알림 기능"
kind: component
aliases: ["Windows Notification Facility", "WNF state name", "NtUpdateWnfStateData"]
summary: "Windows Notification Facility. 커널이 관리하는 게시/구독 방식의 상태 알림 장치. 문서화되지 않았다."
defined_in: "ntoskrnl.exe · 비공개 API"
related: ["[[Pool spray]]", "[[ETW]]", "[[ALPC]]"]
status: draft
---

## 어떻게 쓰이나

- 64비트 상태 이름(state name)에 데이터를 쓰면, 그 이름을 구독한 쪽이 알림을 받는다.
- 시스템 콜: `NtUpdateWnfStateData`, `NtQueryWnfStateData`, `NtSubscribeWnfStateChange`.
- OS 구성요소들이 네트워크 상태, 설정 변경 등을 알리는 데 쓴다.

## 헷갈리는 점

- 사용자가 크기를 정해 커널 풀에 데이터를 둘 수 있어서, 공개 익스플로잇 연구에서 [[Pool spray]] 객체로 언급된 적이 있다. 이 노트는 개념만 다룬다.
- ETW(로그 기록)나 ALPC(메시지 전달)와 목적이 다르다.
