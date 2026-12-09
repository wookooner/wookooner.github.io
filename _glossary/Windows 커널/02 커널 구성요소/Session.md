---
title: "세션"
ko: "Session"
kind: concept
aliases: ["Session 0", "세션 0", "Session 0 isolation"]
summary: "로그온 단위로 나뉜 영역. 서비스는 세션 0, 사용자는 세션 1 이상에서 돈다."
related: ["[[win32k.sys]]", "[[Object namespace]]"]
autolink: false
status: draft
---

## 어떻게 쓰이나

- Vista부터 **Session 0 격리**: 서비스·시스템 프로세스는 세션 0, 대화형 사용자는 세션 1+.
- 세션마다 [[win32k.sys]] 데이터, `\Sessions\<n>\BaseNamedObjects` 같은 객체 네임스페이스가 따로 있다. → [[Object namespace]]

## 헷갈리는 점

- 로그온 세션(LSA의 LUID)과 터미널 세션(이 노트)은 다른 개념이다.
