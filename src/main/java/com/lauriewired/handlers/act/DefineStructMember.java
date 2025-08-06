package com.lauriewired.handlers.act;

import com.lauriewired.handlers.Handler;
import com.sun.net.httpserver.HttpExchange;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Program;

import com.google.gson.Gson;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

import static com.lauriewired.util.GhidraUtils.*;
import static com.lauriewired.util.ParseUtils.*;
import static com.lauriewired.util.StructUtils.StructMember;
import ghidra.program.model.data.CategoryPath;
import static ghidra.program.util.GhidraProgramUtilities.getCurrentProgram;

/**
 * Handler for defining a member in a structure at a specific offset in Ghidra.
 * This handler defines what's at specific offsets within a predetermined struct size.
 * This is designed for reverse engineering workflows where struct size is predetermined
 * and members are discovered during analysis.
 * 
 * Behavior:
 * - If no member exists at the specified offset, a new member will be defined there
 * - If a member already exists at the offset, it will be replaced with the new definition
 * - The struct size will not change - this only defines members within existing boundaries
 * 
 * Expects a POST request with parameters:
 * - struct_name: Name of the structure to modify
 
 * - member: JSON object of the member to define, with fields:
 *   - type: Data type of the member
 *   - name: Name of the member
 *   - comment: Comment for the member (optional)
 *   - offset: Offset in bytes where this member should be placed (required)
 */
public final class DefineStructMember extends Handler {
	/**
	 * Constructor for the DefineStructMember handler.
	 *
	 * @param tool The Ghidra plugin tool instance.
	 */
	public DefineStructMember(PluginTool tool) {
		super(tool, "/define_struct_member");
	}

	/**
	 * Handles the HTTP request to define a member in a structure.
	 *
	 * @param exchange The HTTP exchange containing the request and response.
	 * @throws IOException If an I/O error occurs during handling.
	 */
	@Override
	public void handle(HttpExchange exchange) throws IOException {
		Map<String, String> params = parsePostParams(exchange);
		String structName = params.get("struct_name");

		String memberJson = params.get("member");

		if (structName == null || memberJson == null) {
			sendResponse(exchange, "struct_name and member are required");
			return;
		}
		sendResponse(exchange, defineStructMember(structName, memberJson));
	}

	/**
	 * Defines a member in a structure at a specific offset in the current Ghidra program.
	 * This method defines what's at a specific offset within the predetermined struct size.
	 *
	 * @param structName The name of the structure to modify.
	 * @param category   The category path where the structure is located (optional).
	 * @param memberJson JSON object of the member to define.
	 * @return A message indicating success or failure.
	 */
	private String defineStructMember(String structName, String memberJson) {
		Program program = getCurrentProgram(tool);
		if (program == null)
			return "No program loaded";

		final AtomicReference<String> result = new AtomicReference<>();
		try {
			SwingUtilities.invokeAndWait(() -> {
				int txId = program.startTransaction("Define Struct Member");
				boolean success = false;
				try {
					DataTypeManager dtm = program.getDataTypeManager();
					CategoryPath path = new CategoryPath("/");
					DataType dt = dtm.getDataType(path, structName);

					if (dt == null || !(dt instanceof Structure)) {
						result.set("Error: Struct " + structName + " not found");
						return;
					}
					Structure struct = (Structure) dt;

					if (memberJson != null && !memberJson.isEmpty()) {
						Gson gson = new Gson();
						StructMember member = gson.fromJson(memberJson, StructMember.class);

						if (member.offset == -1) {
							result.set("Error: Offset is required for defining struct members");
							return;
						}

						DataType memberDt = resolveDataType(tool, dtm, member.type);
						if (memberDt == null) {
							result.set("Error: Could not resolve data type '" + member.type + 
									"' for member '" + member.name + "'");
							return;
						}

						// Use replaceAtOffset to define the member at the specified offset
						// without changing the struct size
						struct.replaceAtOffset((int) member.offset, memberDt, -1, member.name, member.comment);
						
						result.set("Successfully defined member '" + member.name + "' at offset " + 
								(int)member.offset + " in struct '" + structName + "'");
						success = true;
					}

				} catch (Exception e) {
					result.set("Error: Failed to define member in struct: " + e.getMessage());
				} finally {
					program.endTransaction(txId, success);
				}
			});
		} catch (InterruptedException | InvocationTargetException e) {
			return "Error: Failed to execute define struct member on Swing thread: " + e.getMessage();
		}
		return result.get();
	}
}
