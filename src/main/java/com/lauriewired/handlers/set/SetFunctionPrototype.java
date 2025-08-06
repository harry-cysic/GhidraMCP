package com.lauriewired.handlers.set;

import com.lauriewired.handlers.Handler;
import com.sun.net.httpserver.HttpExchange;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.task.ConsoleTaskMonitor;

import javax.swing.*;
import java.lang.reflect.InvocationTargetException;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.lauriewired.util.ParseUtils.parsePostParams;
import static com.lauriewired.util.ParseUtils.sendResponse;
import static ghidra.program.util.GhidraProgramUtilities.getCurrentProgram;

/**
 * Handler to set a function prototype in Ghidra
 * This handler processes HTTP requests to set a function prototype based on the
 * provided address and prototype string.
 */
public final class SetFunctionPrototype extends Handler {
	/**
	 * Constructor for the SetFunctionPrototype handler
	 *
	 * @param tool The Ghidra plugin tool instance
	 */
	public SetFunctionPrototype(PluginTool tool) {
		super(tool, "/set_function_prototype");
	}

	/**
	 * Result class to encapsulate success/failure and error messages
	 */
	private static class PrototypeResult {
		/** Indicates if the prototype was set successfully */
		private final boolean success;

		/** Detailed error message if the operation failed */
		private final String errorMessage;

		/**
		 * Constructor for PrototypeResult
		 *
		 * @param success      Indicates if the operation was successful
		 * @param errorMessage Detailed error message if applicable
		 */
		public PrototypeResult(boolean success, String errorMessage) {
			this.success = success;
			this.errorMessage = errorMessage;
		}

		/**
		 * Getters for success status and error message
		 */
		public boolean isSuccess() {
			return success;
		}

		/**
		 * Get the error message if the operation failed
		 *
		 * @return Error message or empty string if successful
		 */
		public String getErrorMessage() {
			return errorMessage;
		}
	}

	/**
	 * Handle the HTTP request to set a function prototype
	 *
	 * @param exchange The HTTP exchange containing the request and response
	 * @throws Exception If an error occurs during processing
	 */
	@Override
	public void handle(HttpExchange exchange) throws Exception {
		Map<String, String> params = parsePostParams(exchange);
		String functionAddress = params.get("function_address");
		String prototype = params.get("prototype");

		// Call the set prototype function and get detailed result
		PrototypeResult result = setFunctionPrototype(functionAddress, prototype);

		if (result.isSuccess()) {
			// Even with successful operations, include any warning messages for debugging
			String successMsg = "Function prototype set successfully";
			if (!result.getErrorMessage().isEmpty()) {
				successMsg += "\n\nWarnings/Debug Info:\n" + result.getErrorMessage();
			}
			sendResponse(exchange, successMsg);
		} else {
			// Return the detailed error message to the client
			sendResponse(exchange, "Failed to set function prototype: " + result.getErrorMessage());
		}
	}

	/**
	 * Set the function prototype for a given function address
	 *
	 * @param functionAddrStr The address of the function as a string
	 * @param prototype       The prototype string to set
	 * @return PrototypeResult indicating success or failure with error message
	 */
	private PrototypeResult setFunctionPrototype(String functionAddrStr, String prototype) {
		// Input validation
		Program program = getCurrentProgram(tool);
		if (program == null)
			return new PrototypeResult(false, "No program loaded");
		if (functionAddrStr == null || functionAddrStr.isEmpty()) {
			return new PrototypeResult(false, "Function address is required");
		}
		if (prototype == null || prototype.isEmpty()) {
			return new PrototypeResult(false, "Function prototype is required");
		}

		final StringBuilder errorMessage = new StringBuilder();
		final AtomicBoolean success = new AtomicBoolean(false);

		try {
			SwingUtilities.invokeAndWait(
					() -> applyFunctionPrototype(program, functionAddrStr, prototype, success, errorMessage));
		} catch (InterruptedException | InvocationTargetException e) {
			String msg = "Failed to set function prototype on Swing thread: " + e.getMessage();
			errorMessage.append(msg);
			Msg.error(this, msg, e);
		}

		return new PrototypeResult(success.get(), errorMessage.toString());
	}

	/**
	 * Apply the function prototype in a Swing thread to avoid blocking the UI
	 *
	 * @param program         The current program
	 * @param functionAddrStr The address of the function as a string
	 * @param prototype       The prototype string to set
	 * @param success         Atomic boolean to indicate success
	 * @param errorMessage    StringBuilder to collect error messages
	 */
	private void applyFunctionPrototype(Program program, String functionAddrStr, String prototype,
			AtomicBoolean success, StringBuilder errorMessage) {
		try {
			// Get the address and function
			Address addr = program.getAddressFactory().getAddress(functionAddrStr);
			Function func = program.getListing().getFunctionContaining(addr);

			if (func == null) {
				String msg = "Could not find function at address: " + functionAddrStr;
				errorMessage.append(msg);
				Msg.error(this, msg);
				return;
			}

			Msg.info(this, "Setting prototype for function " + func.getName() + ": " + prototype);

			// Store original prototype as a comment for reference
			addPrototypeComment(program, func, prototype);

			// Use ApplyFunctionSignatureCmd to parse and apply the signature
			parseFunctionSignatureAndApply(program, addr, prototype, success, errorMessage);

		} catch (Exception e) {
			String msg = "Error setting function prototype: " + e.getMessage();
			errorMessage.append(msg);
			Msg.error(this, msg, e);
		}
	}

	/**
	 * Add a comment to the function indicating the prototype being set
	 *
	 * @param program   The current program
	 * @param func      The function to add the comment to
	 * @param prototype The prototype string being set
	 */
	private void addPrototypeComment(Program program, Function func, String prototype) {
		int txComment = program.startTransaction("Add prototype comment");
		try {
			program.getListing().setComment(
					func.getEntryPoint(),
					CodeUnit.PLATE_COMMENT,
					"Setting prototype: " + prototype);
		} finally {
			program.endTransaction(txComment, true);
		}
	}

	/**
	 * Parse the function signature from the prototype string and apply it to the
	 * function, protecting names from the original symbol table
	 *
	 * @param program      The current program
	 * @param addr         The address of the function
	 * @param prototype    The prototype string to set
	 * @param success      Atomic boolean to indicate success
	 * @param errorMessage StringBuilder to collect error messages
	 */
	private void parseFunctionSignatureAndApply(Program program, Address addr, String prototype,
			AtomicBoolean success, StringBuilder errorMessage) {
		// Use ApplyFunctionSignatureCmd to parse and apply the signature
		int txProto = program.startTransaction("Set function prototype");
		try {
			// Get the function to check if name should be protected
			Function func = program.getListing().getFunctionContaining(addr);
			boolean protectName = func != null && func.getSymbol().getSource() == SourceType.IMPORTED;
			
			// Get data type manager
			DataTypeManager dtm = program.getDataTypeManager();

			// Get data type manager service
			ghidra.app.services.DataTypeManagerService dtms = tool
					.getService(ghidra.app.services.DataTypeManagerService.class);

			// Create function signature parser
			ghidra.app.util.parser.FunctionSignatureParser parser = new ghidra.app.util.parser.FunctionSignatureParser(
					dtm, dtms);

			// Parse the prototype into a function signature
			ghidra.program.model.data.FunctionDefinitionDataType sig = parser.parse(null, prototype);

			if (sig == null) {
				String msg = "Failed to parse function prototype";
				errorMessage.append(msg);
				Msg.error(this, msg);
				return;
			}

			// If the function name is protected, preserve the original name
			if (protectName && func != null) {
				String originalName = func.getName();
				
				// Create a new signature with the original name preserved
				ghidra.program.model.data.FunctionDefinitionDataType protectedSig = 
					new ghidra.program.model.data.FunctionDefinitionDataType(originalName, dtm);
				
				// Copy the return type and arguments from the parsed signature
				protectedSig.setReturnType(sig.getReturnType());
				protectedSig.setArguments(sig.getArguments());
				if (sig.hasVarArgs()) {
					protectedSig.setVarArgs(true);
				}
				
				sig = protectedSig;
				errorMessage.append("Function name protected (from original symbol table). ");
				Msg.info(this, "Protected function name '" + originalName + "' from renaming");
			}

			// Create and apply the command
			ghidra.app.cmd.function.ApplyFunctionSignatureCmd cmd = new ghidra.app.cmd.function.ApplyFunctionSignatureCmd(
					addr, sig, SourceType.USER_DEFINED);

			// Apply the command to the program
			boolean cmdResult = cmd.applyTo(program, new ConsoleTaskMonitor());

			if (cmdResult) {
				success.set(true);
				String msg = "Successfully applied function signature";
				if (protectName) {
					msg += " (name protected)";
				}
				Msg.info(this, msg);
			} else {
				String msg = "Command failed: " + cmd.getStatusMsg();
				errorMessage.append(msg);
				Msg.error(this, msg);
			}
		} catch (Exception e) {
			String msg = "Error applying function signature: " + e.getMessage();
			errorMessage.append(msg);
			Msg.error(this, msg, e);
		} finally {
			program.endTransaction(txProto, success.get());
		}
	}
}
