package com.lauriewired.handlers.set;

import com.lauriewired.handlers.Handler;
import com.sun.net.httpserver.HttpExchange;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

import javax.swing.*;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.util.Map;

import static com.lauriewired.util.GhidraUtils.resolveDataType;
import static com.lauriewired.util.ParseUtils.parsePostParams;
import static com.lauriewired.util.ParseUtils.sendResponse;
import static ghidra.program.util.GhidraProgramUtilities.getCurrentProgram;

/**
 * Handler for setting the data type of global data at a specific address.
 * Expects POST parameters: "address" (the address of the data) and "dataType"
 * (the new data type name).
 */
public final class RetypeData extends Handler {
	/**
	 * Constructs a new RetypeData handler.
	 *
	 * @param tool the PluginTool instance to use for program access
	 */
	public RetypeData(PluginTool tool) {
		super(tool, "/retypeData");
	}

	/**
	 * Handles the HTTP request to set the data type at a specified address.
	 * Expects POST parameters "address" and "dataType".
	 *
	 * @param exchange the HttpExchange object containing the request
	 * @throws IOException if an I/O error occurs
	 */
	@Override
	public void handle(HttpExchange exchange) throws IOException {
		Map<String, String> params = parsePostParams(exchange);
		String response = retypeDataAtAddress(params.get("address"), params.get("dataType"));
		sendResponse(exchange, response);
	}

	/**
	 * Sets the data type for data at the specified address in the current program.
	 * Creates data if none exists at the address, or updates existing data type.
	 *
	 * @param addressStr the address of the data as a string
	 * @param dataTypeName the new data type name
	 * @return result message indicating success or failure
	 */
	private String retypeDataAtAddress(String addressStr, String dataTypeName) {
		Program program = getCurrentProgram(tool);
		if (program == null)
			return "No program loaded";

		if (addressStr == null || addressStr.trim().isEmpty()) {
			return "Address parameter is required";
		}

		if (dataTypeName == null || dataTypeName.trim().isEmpty()) {
			return "Data type parameter is required";
		}

		final StringBuilder result = new StringBuilder();
		try {
			SwingUtilities.invokeAndWait(() -> {
				int tx = program.startTransaction("Retype data");
				boolean success = false;
				try {
					Address addr = program.getAddressFactory().getAddress(addressStr);
					if (addr == null) {
						result.append("Invalid address: " + addressStr);
						return;
					}

					DataTypeManager dtm = program.getDataTypeManager();
					DataType dataType = resolveDataType(tool, dtm, dataTypeName);
					
					if (dataType == null) {
						result.append("Could not resolve data type: " + dataTypeName);
						return;
					}

					Listing listing = program.getListing();
					
					// Try to clear any existing data first
					try {
						listing.clearCodeUnits(addr, addr.add(dataType.getLength() - 1), false);
					} catch (Exception e) {
						// If clearing fails, try to continue anyway
						Msg.debug(this, "Could not clear existing data at " + addressStr + ": " + e.getMessage());
					}

					// Create the new data
					Data newData = listing.createData(addr, dataType);
					
					if (newData != null) {
						result.append("Successfully set data type '" + dataType.getName() + 
								"' at address " + addressStr);
						success = true;
					} else {
						result.append("Failed to create data of type '" + dataType.getName() + 
								"' at address " + addressStr);
					}

				} catch (Exception e) {
					result.append("Error setting data type: " + e.getMessage());
					Msg.error(this, "Retype data error", e);
				} finally {
					program.endTransaction(tx, success);
				}
			});
		} catch (InterruptedException | InvocationTargetException e) {
			return "Failed to execute retype data on Swing thread: " + e.getMessage();
		}
		return result.toString();
	}
}