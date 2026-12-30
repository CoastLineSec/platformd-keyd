/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "keyd.h"

int maintenance_prepare(Account *a, Operation *o);
int maintenance_verify(Account *a, const Operation *o);
int maintenance_reply(sd_varlink *link, Account *a, const Operation *o);
