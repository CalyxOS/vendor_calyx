/*
 * SPDX-FileCopyrightText: 2026 The Calyx Institute
 * SPDX-License-Identifier: Apache-2.0
 */

package org.calyxos.setupwizard.partner

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import com.google.android.setupcompat.partnerconfig.PartnerConfig
import com.google.android.setupcompat.partnerconfig.PartnerConfig.ResourceType
import com.google.android.setupcompat.partnerconfig.PartnerConfigHelper.IS_DYNAMIC_COLOR_ENABLED_METHOD
import com.google.android.setupcompat.partnerconfig.PartnerConfigHelper.IS_EMBEDDED_ACTIVITY_ONE_PANE_ENABLED_METHOD
import com.google.android.setupcompat.partnerconfig.PartnerConfigHelper.IS_FULL_DYNAMIC_COLOR_ENABLED_METHOD
import com.google.android.setupcompat.partnerconfig.PartnerConfigHelper.IS_GLIF_EXPRESSIVE_ENABLED
import com.google.android.setupcompat.partnerconfig.PartnerConfigHelper.IS_SUW_DAY_NIGHT_ENABLED_METHOD
import com.google.android.setupcompat.partnerconfig.PartnerConfigHelper.SUW_GET_PARTNER_CONFIG_METHOD
import com.google.android.setupcompat.partnerconfig.ResourceEntry

class PartnerConfigProvider : ContentProvider() {

    override fun onCreate() = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val resolver = requireContext().contentResolver
        require(Settings.Secure.getInt(resolver, Settings.Secure.USER_SETUP_COMPLETE, 0) == 0) {
            "Setup is complete"
        }
        return when (method) {
            SUW_GET_PARTNER_CONFIG_METHOD -> partnerConfig()
            IS_DYNAMIC_COLOR_ENABLED_METHOD,
            IS_FULL_DYNAMIC_COLOR_ENABLED_METHOD,
            IS_SUW_DAY_NIGHT_ENABLED_METHOD,
            IS_EMBEDDED_ACTIVITY_ONE_PANE_ENABLED_METHOD,
            IS_GLIF_EXPRESSIVE_ENABLED -> flag(method, true)
            else -> throw IllegalArgumentException("Unsupported method: $method")
        }
    }

    private fun flag(method: String, value: Boolean) = Bundle().apply { putBoolean(method, value) }

    private fun partnerConfig() =
        Bundle().apply {
            val context = requireContext()
            for (config in PartnerConfig.values()) {
                val name = config.resourceName
                val type =
                    when (config.resourceType) {
                        ResourceType.DIMENSION -> "dimen"
                        ResourceType.STRING_ARRAY -> "array"
                        else -> config.resourceType.name.lowercase()
                    }
                val id = context.resources.getIdentifier(name, type, context.packageName)
                if (id != 0) {
                    putBundle(name, ResourceEntry(context.packageName, name, id).toBundle())
                }
            }
        }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ) = 0
}
