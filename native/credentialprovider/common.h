//
// THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
// ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
// PARTICULAR PURPOSE.
//
// Copyright (c) Microsoft Corporation. All rights reserved.
//
// This file contains some global variables that describe what our
// sample tile looks like.  For example, it defines what fields a tile has 
// and which fields show in which states of LogonUI.

#pragma once
#include <helpers.h>

// The indexes of each of the fields in our credential provider's tiles.
enum SAMPLE_FIELD_ID 
{
    SFI_TILEIMAGE       = 0,
    SFI_TITLE           = 1,
    SFI_USERNAME        = 2,
    SFI_PASSWORD        = 3,
    SFI_OTP             = 4,
    SFI_SUBMIT_BUTTON   = 5,
    SFI_RECOVER_LINK    = 6,
    SFI_RECOVERY_TITLE  = 7,
    SFI_RECOVERY_Q1     = 8,
    SFI_RECOVERY_A1     = 9,
    SFI_RECOVERY_Q2     = 10,
    SFI_RECOVERY_A2     = 11,
    SFI_RECOVERY_Q3     = 12,
    SFI_RECOVERY_A3     = 13,
    SFI_RECOVERY_CONSENT = 14,
    SFI_NUM_FIELDS      = 15,
};

// The first value indicates when the tile is displayed (selected, not selected)
// the second indicates things like whether the field is enabled, whether it has key focus, etc.
struct FIELD_STATE_PAIR
{
    CREDENTIAL_PROVIDER_FIELD_STATE cpfs;
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE cpfis;
};

// These two arrays are seperate because a credential provider might
// want to set up a credential with various combinations of field state pairs 
// and field descriptors.

// The field state value indicates whether the field is displayed
// in the selected tile, the deselected tile, or both.
// The Field interactive state indicates when 
static const FIELD_STATE_PAIR s_rgFieldStatePairs[] = 
{
    { CPFS_DISPLAY_IN_BOTH, CPFIS_NONE },                  // SFI_TILEIMAGE
    { CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE },         // SFI_TITLE
    { CPFS_DISPLAY_IN_BOTH, CPFIS_NONE },                  // SFI_USERNAME
    { CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE },         // SFI_PASSWORD
    { CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_FOCUSED },      // SFI_OTP
    { CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE },         // SFI_SUBMIT_BUTTON
    { CPFS_DISPLAY_IN_SELECTED_TILE, CPFIS_NONE },         // SFI_RECOVER_LINK
    { CPFS_HIDDEN, CPFIS_NONE },                           // SFI_RECOVERY_TITLE
    { CPFS_HIDDEN, CPFIS_NONE },                           // SFI_RECOVERY_Q1
    { CPFS_HIDDEN, CPFIS_NONE },                           // SFI_RECOVERY_A1
    { CPFS_HIDDEN, CPFIS_NONE },                           // SFI_RECOVERY_Q2
    { CPFS_HIDDEN, CPFIS_NONE },                           // SFI_RECOVERY_A2
    { CPFS_HIDDEN, CPFIS_NONE },                           // SFI_RECOVERY_Q3
    { CPFS_HIDDEN, CPFIS_NONE },                           // SFI_RECOVERY_A3
    { CPFS_HIDDEN, CPFIS_NONE },                           // SFI_RECOVERY_CONSENT
};

// Field descriptors for unlock and logon.
// The first field is the index of the field.
// The second is the type of the field.
// The third is the name of the field, NOT the value which will appear in the field.
static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_rgCredProvFieldDescriptors[] =
{
    { SFI_TILEIMAGE, CPFT_TILE_IMAGE, L"Image" },
    { SFI_TITLE, CPFT_LARGE_TEXT, L"RDP-2FA sign-in" },
    { SFI_USERNAME, CPFT_EDIT_TEXT, L"User name" },
    { SFI_PASSWORD, CPFT_PASSWORD_TEXT, L"Password" },
    { SFI_OTP, CPFT_PASSWORD_TEXT, L"One-time code" },
    { SFI_SUBMIT_BUTTON, CPFT_SUBMIT_BUTTON, L"Submit" },
    { SFI_RECOVER_LINK, CPFT_COMMAND_LINK, L"Can't access your authenticator? Recover with answers" },
    { SFI_RECOVERY_TITLE, CPFT_SMALL_TEXT, L"Answer your saved recovery questions" },
    { SFI_RECOVERY_Q1, CPFT_SMALL_TEXT, L"Recovery question 1" },
    { SFI_RECOVERY_A1, CPFT_PASSWORD_TEXT, L"Answer 1" },
    { SFI_RECOVERY_Q2, CPFT_SMALL_TEXT, L"Recovery question 2" },
    { SFI_RECOVERY_A2, CPFT_PASSWORD_TEXT, L"Answer 2" },
    { SFI_RECOVERY_Q3, CPFT_SMALL_TEXT, L"Recovery question 3" },
    { SFI_RECOVERY_A3, CPFT_PASSWORD_TEXT, L"Answer 3" },
    { SFI_RECOVERY_CONSENT, CPFT_CHECKBOX, L"By entering through recovery mode, the 2FA-RDP will be reset and disabled" },
};
